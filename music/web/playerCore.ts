import {createStore, SetStoreFunction, unwrap} from 'solid-js/store';
import type {Message} from '@layer';
import type {MyDocument} from '@appManagers/appDocsManager';
import type {AppMediaPlaybackController, MediaItem, MediaListLoader, MediaListLoaderFactory} from '@components/appMediaPlaybackController';
import {NULL_PEER_ID} from '@appManagers/constants';
import ListenerSetter from '@helpers/listenerSetter';
import ListLoader from '@helpers/listLoader';
import setCurrentTime from '@helpers/dom/setCurrentTime';
import {MusicError, toMusicError} from '@components/plumaMusic/errors';
import {isMusicMid, nextMusicMid} from '@components/plumaMusic/message';
import {followingInQueue, jumpInQueue, QueueEntry, shuffle, sideOfQueue} from '@components/plumaMusic/queue';
import type {MusicId, PlaybackState, Track} from '@components/plumaMusic/types';

/** The server waits for a copy a while itself before it says that the track is being prepared */
const PREPARING_PAUSE = 1500;
const PREPARING_LIMIT = 3 * 60e3;
/** How long a document is played without asking for it anew: its reference and its copy live longer */
const FILE_AGE = 30 * 60e3;
const REPORT_EVERY = 60e3;
/** A queue that goes on (a radio, the music of a chat) asks for more when this many tracks are left */
const AHEAD = 3;
/** Seconds a track plays after its file was asked for anew until that counts as mended */
const RETRY_PROVED = 10;

export type TrackFile = {
  track: Track,
  doc: MyDocument,
  /** The file is on this device: it plays from here, whatever the network and the server are at */
  url?: string
};

/** The message of a chat a track was played from */
export type MessageRef = {peerId: PeerId, mid: number, threadId?: number};

export type PlayerEntry = QueueEntry<Track> & {
  source?: MessageRef,
  /** An audio file of a chat, among the tracks of its music: it plays in its own message */
  message?: Message.message,
  /** The timecode its message was sent with */
  startAt?: number,
  /** Added after the end of what the user chose (autoplay) */
  auto?: boolean
};

/** The entries beyond one end of the queue; none at the end of the list */
export type QueueSource = (edge: PlayerEntry, after: boolean) => Promise<PlayerEntry[]>;

export type PlayerDeps = {
  controller: Pick<AppMediaPlaybackController, 'addMedia' | 'addEventListener' | 'setSearchContext' | 'setTargets' |
    'resolveWaitingForLoadMedia' | 'pause' | 'stop'>,
  getTrackFile: (id: MusicId) => Promise<TrackFile>,
  getRadio: (seed: MusicId) => Promise<Track[]>,
  report: (id: MusicId, position: number, state: PlaybackState) => void,
  createMessage: (doc: MyDocument, mid: number) => Promise<Message.message>,
  /** Whether the queue goes on with a radio after its last track */
  isAutoplay: () => boolean,
  /** Downloads a document the browser cannot stream; resolves at once for one it can */
  prepareDocument: (doc: MyDocument) => Promise<unknown>,
  /** Tells the user why a track did not start */
  notify: (error: MusicError) => void,
  log: (...args: any[]) => void
};

export type PlayerStatus = 'idle' | 'preparing' | 'playing' | 'paused' | 'failed';

export type PlayerState = {
  entries: PlayerEntry[],
  /** The entry that plays or is about to; -1 with no queue */
  index: number,
  status: PlayerStatus,
  /** The track plays but waits for its next bytes */
  buffering: boolean,
  /** The tracks the source turned out to have lost, by id */
  gone: Record<string, true>,
  /** The element of the current track, while there is one */
  media: HTMLMediaElement | undefined,
  /** Where the track that is awaited will start from, in seconds */
  startsAt: number,
  /** The element knows how long the track is: there is a line to seek by */
  loaded: boolean
};

export type PlayOptions = {
  /** Seconds to start from: the timecode of a message */
  startAt?: number,
  /** The queue is a station: it goes on after its last track */
  radio?: boolean,
  /** The rest of a list that is shown by pages: it joins the queue once it is there */
  more?: () => Promise<Track[]>
};

const toEntries = (tracks: Track[]): PlayerEntry[] => tracks.map((track) => ({mid: nextMusicMid(), track}));

/**
 * The queue as the app's player reads it (MediaListLoader): "next" and "previous" of the bar over a
 * chat, of the media keys and of the lock screen come here, and so does the end of a track.
 */
class QueueListLoader extends ListLoader<MediaItem, Message.message> implements MediaListLoader {
  constructor(private player: MusicPlayer) {
    super({loadMore: () => Promise.resolve({count: 0, items: []})});
  }

  public load() {
    return Promise.resolve();
  }

  public reset() {}

  public setCurrent(item: MediaItem) {
    this.current = item;
  }

  public getPrevious(withOtherSide?: boolean) {
    return this.player.getSide(false, !!withOtherSide);
  }

  public getNext(withOtherSide?: boolean) {
    return this.player.getSide(true, !!withOtherSide);
  }

  public go(length: number, dispatchJump = true) {
    return this.player.jump(length, dispatchJump);
  }

  public goRound(length: number, dispatchJump = true) {
    return this.player.jump(length, dispatchJump);
  }

  public cleanup() {
    this.player.release();
  }
}

/**
 * Plays a queue of the section in the app's own player (AppMediaPlaybackController), each track in a
 * local message around its document. The player asks for the file of the current track and of the
 * next one; while the server prepares a file it waits, and the state says so.
 */
export class MusicPlayer {
  public readonly state: PlayerState;
  private setState: SetStoreFunction<PlayerState>;

  private deps: PlayerDeps;
  private loader: MediaListLoader;
  private files = new Map<string, {file: Promise<TrackFile>, at: number}>();
  private mediaListeners = new ListenerSetter();
  /** Changes with every start: what an older one was waiting for is dropped */
  private turn = 0;
  /** Changes with every queue: what is still on its way belongs to the one it was asked for */
  private queue = 0;
  private source: QueueSource;
  private extending: {before?: Promise<void>, after?: Promise<void>} = {};
  private position = 0;
  /** The entry whose media failed and was asked for anew, and the place it went on from */
  private retried: {mid: number, position: number};
  private reported: PlaybackState = 'stopped';
  private reportedId: MusicId;
  private reportTimer: number;

  constructor(deps: PlayerDeps) {
    this.deps = deps;
    [this.state, this.setState] = createStore<PlayerState>({
      entries: [],
      index: -1,
      status: 'idle',
      buffering: false,
      gone: {},
      media: undefined,
      startsAt: 0,
      loaded: false
    });

    deps.controller.addEventListener('play', ({message, media}) => this.onControllerPlay(message, media));
    // * another sound takes the turn (a voice message being recorded, a video opened)
    deps.controller.addEventListener('singleMedia', () => this.cancelPreparing());
    deps.controller.addEventListener('stop', () => this.release());
  }

  private loaderFactory: MediaListLoaderFactory = () => {
    return this.loader = new QueueListLoader(this);
  };

  public get currentEntry(): PlayerEntry | undefined {
    return this.state.entries[this.state.index];
  }

  /** Itself and not the store's proxy of it: it goes to the worker, which takes no proxies */
  public get current(): Track | undefined {
    const track = this.currentEntry?.track;
    return track && unwrap(track);
  }

  /** Where the current track is, in seconds, also while its file is awaited; not reactive */
  public get time() {
    return this.position;
  }

  public canPlay = (track: Track) => {
    return !track.pFlags.unavailable && !this.state.gone['' + track.id];
  };

  public isCurrent(id: MusicId) {
    return this.current?.id === id;
  }

  /** Whether the message is the one whose track plays: the same track played elsewhere is not */
  public isMessageCurrent(peerId: PeerId, mid: number) {
    const source = this.currentEntry?.source;
    return !!source && source.mid === mid && source.peerId === peerId;
  }

  // --- The queue ---

  public play(tracks: Track[], index = 0, {startAt = 0, radio = false, more}: PlayOptions = {}) {
    if(!this.setQueue(toEntries(tracks), index, radio ? this.radioSource : undefined)) {
      return;
    }

    const {queue} = this;
    more?.().then((rest) => {
      if(queue === this.queue && rest.length) this.append(toEntries(rest));
    }, (err) => {
      this.deps.log('the rest of the list did not load', err);
    });
    return this.load(index, {startAt});
  }

  /** Plays an entry whose neighbours the source gives: a track of a chat among the chat's music */
  public playEntry(entry: PlayerEntry, source: QueueSource) {
    return this.setQueue([entry], 0, source) && this.load(0);
  }

  /** Shows a queue where it was left, silent: the first press goes on from there */
  public restore(tracks: Track[], index: number, position: number) {
    if(this.state.index >= 0 || !tracks[index]) return;
    ++this.queue;
    this.position = position;
    this.setState({entries: toEntries(tracks), index, status: 'paused', startsAt: position});
  }

  private setQueue(entries: PlayerEntry[], index: number, source: QueueSource) {
    const entry = entries[index];
    if(!entry) {
      return false;
    }

    if(!this.canPlay(entry.track)) {
      this.deps.notify('gone');
      return false;
    }

    // * told of what played before as it stops, by its own name
    this.source = source;
    this.extending = {};
    ++this.queue;
    this.setState({entries, index});
    return true;
  }

  private radioSource: QueueSource = async(edge, after) => {
    if(!after) return [];
    const tracks = await this.deps.getRadio(edge.track.id);
    const known = new Set(this.state.entries.map(({track}) => '' + track.id));
    return toEntries(tracks.filter(({id}) => !known.has('' + id)));
  };

  /** Plays the first track of the list that can be played */
  public playAll(tracks: Track[], options: PlayOptions & {shuffled?: boolean} = {}) {
    const {shuffled, more} = options;
    const queue = shuffled ? shuffle(tracks) : tracks;
    const index = queue.findIndex(this.canPlay);
    if(index < 0) {
      queue.length && this.deps.notify('gone');
      return;
    }

    return this.play(queue, index, {...options, more: more && shuffled ? () => more().then((rest) => shuffle(rest)) : more});
  }

  private append(entries: PlayerEntry[]) {
    this.setState('entries', (old) => [...old, ...entries]);
    // * the last track may have had nothing after it
    if(this.state.status === 'playing') this.fetchNext();
  }

  /** Puts tracks after the current one, or at the end; with nothing in the queue starts them */
  public enqueue(tracks: Track[], next: boolean) {
    if(this.state.index < 0) {
      return this.playAll(tracks);
    }

    const entries = toEntries(tracks);
    // * what the user asks for goes before what autoplay has added
    const auto = this.state.entries.findIndex((entry, at) => entry.auto && at > this.state.index);
    const at = next ? this.state.index + 1 : auto < 0 ? this.state.entries.length : auto;
    this.setState('entries', (old) => [...old.slice(0, at), ...entries, ...old.slice(at)]);
    this.fetchNext();
  }

  public getSide(after: boolean, withOther: boolean): MediaItem[] {
    const {entries, index} = this.state;
    return sideOfQueue(entries, index, after, withOther, this.canPlay).map((entry) => this.toItem(entry));
  }

  /** Takes entries out of the queue; the current one stays */
  public remove(isRemoved: (entry: PlayerEntry) => boolean) {
    const {entries, index} = this.state;
    const current = entries[index];
    const left = entries.filter((entry) => entry === current || !isRemoved(entry));
    if(left.length === entries.length) return;
    this.setState({entries: left, index: left.indexOf(current)});
    if(this.state.status === 'playing') this.fetchNext();
  }

  /** Puts what follows the current track in another order: the entries by their ids */
  public reorderNext(mids: number[]) {
    const {entries, index} = this.state;
    const places = new Map(mids.map((mid, place) => [mid, place]));
    const next = entries.slice(index + 1).sort((a, b) => (places.get(a.mid) ?? Infinity) - (places.get(b.mid) ?? Infinity));
    // * what was put above it by hand is no longer the radio's
    this.setState('entries', [...entries.slice(0, index + 1), ...next]);
    if(this.state.status === 'playing') this.fetchNext();
  }

  public shuffleNext() {
    this.reorderNext(shuffle(this.state.entries.slice(this.state.index + 1)).map(({mid}) => mid));
  }

  /** Autoplay was turned on or off: the radio joins the queue or leaves it */
  public updateAutoplay() {
    if(this.state.index < 0) return;
    if(this.deps.isAutoplay()) this.extend(true);
    else this.remove(({auto}) => auto);
  }

  private toItem({mid, message}: PlayerEntry): MediaItem {
    return {peerId: message?.peerId ?? this.peerId, mid};
  }

  private peerId: PeerId = NULL_PEER_ID;

  /** Goes `length` tracks along the queue and answers the one it goes to */
  public jump(length: number, start = true): MediaItem | undefined {
    const {entries, index} = this.state;
    const to = jumpInQueue(entries, index, length, this.canPlay);
    if(to < 0) {
      return;
    }

    const item = this.toItem(entries[to]);
    if(this.loader) this.loader.current = item;
    if(start) {
      this.load(to, {step: length < 0 ? -1 : 1});
    }

    return item;
  }

  public next() {
    this.jump(1);
  }

  /** Back to the start of the track, or, pressed there, to the one before */
  public previous() {
    const {media} = this.state;
    if(media && media.currentTime > 5) {
      this.seek(0);
    } else if(!this.jump(-1)) {
      this.seek(0);
    }
  }

  /** Goes to an entry of the queue */
  public goTo(mid: number) {
    const {entries, index} = this.state;
    const to = entries.findIndex((entry) => entry.mid === mid);
    if(to < 0 || to === index) return;
    if(!this.canPlay(entries[to].track)) {
      this.deps.notify('gone');
      return;
    }

    if(this.loader) this.loader.current = this.toItem(entries[to]);
    this.load(to);
  }

  /** Goes to a second of the current track; one that is awaited starts from it */
  public seek(time: number) {
    const {media} = this.state;
    this.position = time;
    if(media) setCurrentTime(media, time);
    else this.setState('startsAt', time);
  }

  public toggle() {
    const {status, media} = this.state;
    if(status === 'preparing') {
      this.cancelPreparing();
    } else if(media && !media.paused) {
      media.pause();
    } else {
      this.resume();
    }
  }

  public pause() {
    if(this.state.status === 'preparing') this.cancelPreparing();
    else this.state.media?.pause();
  }

  public resume() {
    const {status, index, media} = this.state;
    if(index < 0 || status === 'preparing') return;
    if(media) this.playMedia(media);
    else this.load(index, {startAt: this.position});
  }

  /** Forgets the queue: the player was closed, or plays something else */
  public release() {
    ++this.turn;
    this.report('stopped');
    this.detach();
    ++this.queue;
    this.files.clear();
    this.source = undefined;
    this.extending = {};
    this.position = 0;
    this.setState({entries: [], index: -1, status: 'idle', buffering: false});
  }

  // --- The file ---

  private getFile(track: Track, fresh?: boolean) {
    const key = '' + track.id;
    const kept = this.files.get(key);
    if(kept && !fresh && Date.now() - kept.at < FILE_AGE) {
      return kept.file;
    }

    const entry = {file: this.deps.getTrackFile(track.id), at: Date.now()};
    this.files.set(key, entry);
    // * a file of this device is opened each time: its address lives as long as it is needed
    entry.file.then(({url}) => !!url, () => true).then((isForgotten) => {
      if(isForgotten && this.files.get(key) === entry) this.files.delete(key);
    });
    return entry.file;
  }

  /** The file, waited for while the server prepares it; nothing when `isWanted` stops being so */
  public async waitForFile(track: Track, isWanted: () => boolean, fresh?: boolean): Promise<TrackFile | undefined> {
    const until = Date.now() + PREPARING_LIMIT;
    for(;;) {
      try {
        const file = await this.getFile(track, fresh);
        return isWanted() ? file : undefined;
      } catch(err) {
        if(!isWanted()) return;
        if(toMusicError(err) !== 'preparing' || Date.now() >= until) throw err;
      }

      await new Promise((resolve) => setTimeout(resolve, PREPARING_PAUSE));
      if(!isWanted()) return;
    }
  }

  private async load(index: number, {startAt, step = 0, fresh = false}: {startAt?: number, step?: number, fresh?: boolean} = {}) {
    const turn = ++this.turn;
    const isWanted = () => turn === this.turn;
    const entry = unwrap(this.state.entries[index]);
    const {track} = entry;
    startAt ??= entry.startAt ?? 0;

    // * what played is silent while the next one is prepared
    this.detach();
    this.deps.controller.pause();
    this.position = startAt;
    this.setState({index, status: 'preparing', buffering: false, startsAt: startAt});
    this.extend(false);
    this.extend(true);
    if(entry.message) {
      this.start(entry.message, startAt);
      return;
    }

    let message: Message.message, url: string;
    let paused: number;
    try {
      // * a file at hand follows at once, and the server is told of the new track alone
      paused = window.setTimeout(() => this.report('paused'), 1000);
      const file = await this.waitForFile(track, isWanted, fresh);
      if(!file) return;
      url = file.url;
      if(!url) await this.deps.prepareDocument(file.doc);
      message = await this.deps.createMessage(file.doc, entry.mid);
      if(!isWanted()) return;
      // * what the server knows of the track by now: whether it has a clip and words
      // * another object, so that what shows the track sees what came with the file: its lyrics, its clip.
      // * The picture stays the one that is shown, and does not load again
      const {cover} = entry.track;
      this.setState('entries', ({mid}) => mid === entry.mid, {
        track: {...file.track, cover: cover && unwrap(cover) || file.track.cover}
      });
    } catch(err) {
      if(isWanted()) this.onLoadError(index, err, step);
      return;
    } finally {
      clearTimeout(paused);
    }

    // * moved while it was awaited (the line of the player)
    this.start(message, this.position, url);
  }

  private onLoadError(index: number, err: unknown, step: number) {
    const error = toMusicError(err);
    this.deps.log('a track did not start', error, err);
    if(error === 'gone') {
      const {track} = this.state.entries[index];
      this.setState('gone', '' + track.id, true);
      this.deps.notify(error);
      // * the queue goes past a track the source has lost; one that was tapped only says so
      if(step && this.jump(step)) return;
    } else {
      this.deps.notify(error);
    }

    this.report('stopped');
    this.setState('status', 'failed');
  }

  private start(message: Message.message, startAt: number, url?: string) {
    const {controller} = this.deps;
    const {mid, peerId} = message;
    if(isMusicMid(mid)) this.peerId = peerId;
    const media = controller.addMedia({message, autoload: false, clean: true});
    this.attach(media);

    controller.setSearchContext({peerId: NULL_PEER_ID, inputFilter: {_: 'inputMessagesFilterEmpty'}, useSearch: false});
    controller.setTargets({peerId, mid}, undefined, undefined, this.loaderFactory);
    if(url) media.src = url;
    else controller.resolveWaitingForLoadMedia(peerId, mid);
    if(startAt || media.currentTime) setCurrentTime(media, startAt);
    this.playMedia(media);
  }

  private playMedia(media: HTMLMediaElement) {
    media.play().catch((err) => {
      if(this.state.media !== media || err?.name === 'AbortError') return;
      // * NotAllowedError: the browser wants a press for the sound, and the button is there for it;
      // * a source that fails comes as the element's own error
      this.deps.log('play was refused', err);
      if(media.paused) this.setState({status: 'paused', buffering: false});
    });
  }

  /** Asks for the file of the next track ahead, so that it follows at once */
  private async fetchNext() {
    const {entries, index} = this.state;
    const to = followingInQueue(entries, index, this.canPlay);
    if(to < 0) return;

    const {track, message} = unwrap(entries[to]);
    if(message) return;
    const turn = this.turn;
    try {
      await this.waitForFile(track, () => turn === this.turn);
    } catch(err) {
      this.deps.log('the next track is not at hand', err);
      if(toMusicError(err) === 'gone') {
        this.setState('gone', '' + track.id, true);
        if(turn === this.turn) this.fetchNext();
      }
    }
  }

  /** Asks the source for more as the playing comes near an end of the queue; after the last track, autoplay */
  private extend(after: boolean) {
    const {entries, index} = this.state;
    const side = after ? 'after' : 'before';
    const left = after ? entries.length - 1 - index : index;
    const auto = !this.source && after && this.deps.isAutoplay() && !entries[index].source;
    const source = this.source ?? (auto ? this.radioSource : undefined);
    if(!source || this.extending[side] || left >= (auto ? 1 : AHEAD)) return;

    const {queue} = this;
    const promise = this.extending[side] = source(unwrap(entries[after ? entries.length - 1 : 0]), after).then((more) => {
      // * another queue meanwhile
      if(queue !== this.queue || !more.length) return;
      if(auto) this.append(more.map((entry) => ({...entry, auto: true})));
      else if(after) this.append(more);
      else this.setState((state) => ({entries: [...more, ...state.entries], index: state.index + more.length}));
    }, (err) => {
      // * the next track asks again
      this.deps.log('the queue did not go on', err);
    }).finally(() => {
      if(this.extending[side] === promise) this.extending[side] = undefined;
    });
  }

  // --- The media ---

  private attach(media: HTMLMediaElement) {
    this.detach();
    this.setState({media, loaded: media.readyState > 0});
    const listeners = this.mediaListeners;
    listeners.add(media)('loadedmetadata', () => this.setState('loaded', true));
    listeners.add(media)('playing', () => {
      this.setState({status: 'playing', buffering: false});
      this.report('playing');
      this.updatePositionState();
      this.fetchNext();
    });
    listeners.add(media)('waiting', () => {
      if(!media.paused) this.setState('buffering', true);
    });
    listeners.add(media)('pause', () => {
      // * at the end of a track the browser pauses it first; the next one says the rest
      if(media.ended) return;
      this.setState({status: 'paused', buffering: false});
      this.report('paused');
      this.updatePositionState();
    });
    listeners.add(media)('timeupdate', () => {
      // * an element that lost its source says it is at the start: the place is still needed
      if(!media.readyState) return;
      this.position = media.currentTime;
      // * it plays again: a failure from here on is another one
      if(this.retried && this.position > this.retried.position + RETRY_PROVED) this.retried = undefined;
    });
    ['seeked', 'ratechange', 'durationchange'].forEach((event) => {
      listeners.add(media)(event as 'seeked', () => this.updatePositionState());
    });
    listeners.add(media)('error', () => this.onMediaError(media));
  }

  private detach() {
    this.mediaListeners.removeAll();
    this.setState({media: undefined, loaded: false, buffering: false});
    if('mediaSession' in navigator) {
      navigator.mediaSession.setPositionState?.();
    }
  }

  /**
   * The bytes stopped coming. The server may have dropped the copy meanwhile, and it then gives a
   * new document, which the reference of the old one cannot lead to: the track is asked for anew,
   * once, and goes on from its place.
   */
  private onMediaError(media: HTMLMediaElement) {
    const {index} = this.state;
    const entry = this.state.entries[index];
    if(this.state.media !== media || !entry) return;

    this.deps.log('the media failed', media.error);
    if(this.retried?.mid === entry.mid || entry.message) {
      this.report('stopped');
      this.detach();
      this.setState('status', 'failed');
      this.deps.notify('failed');
      return;
    }

    const mid = nextMusicMid(), {position} = this;
    this.retried = {mid, position};
    this.setState('entries', index, 'mid', mid);
    this.load(index, {startAt: position, fresh: true});
  }

  private onControllerPlay({mid, peerId}: Message.message, media: HTMLMediaElement) {
    // * told a task late: what was paused meanwhile, for the next track, does not come back
    if(this.state.media === media || media.paused) return;

    const index = this.state.entries.findIndex((entry) => {
      return entry.mid === mid && (entry.message ? entry.message.peerId === peerId : isMusicMid(mid));
    });
    if(index < 0) {
      this.cancelPreparing();
      return;
    }

    // * the track before was started again, from the bar over a chat, while the next one was awaited
    ++this.turn;
    this.position = media.currentTime;
    this.setState({index, status: 'playing', buffering: false});
    this.attach(media);
    this.report('playing');
  }

  private cancelPreparing() {
    if(this.state.status !== 'preparing') return;
    ++this.turn;
    this.setState({status: 'paused', buffering: false});
  }

  // --- What the system and the server know of it ---

  /** The seek bar of the lock screen; the names and the cover are set by the app's player */
  private updatePositionState() {
    const {media} = this.state;
    if(!media || !('mediaSession' in navigator) || !Number.isFinite(media.duration) || !media.duration) return;
    navigator.mediaSession.setPositionState?.({
      duration: media.duration,
      playbackRate: media.playbackRate || 1,
      position: Math.min(media.currentTime, media.duration)
    });
  }

  private report(state: PlaybackState) {
    clearInterval(this.reportTimer);
    // * an audio file of a chat is no track of the section: whoever played one before has stopped
    if(state === 'playing' && this.currentEntry?.message) state = 'stopped';
    const id = state === 'playing' ? this.current?.id : this.reportedId;
    if(id === undefined || (state === this.reported && id === this.reportedId && state !== 'playing')) return;
    if(state !== 'playing' && this.reported === 'stopped') return;

    this.reported = state;
    this.reportedId = id;
    this.deps.report(id, this.position, state);
    if(state === 'playing') {
      this.reportTimer = window.setInterval(() => {
        this.deps.report(id, this.position, 'playing');
      }, REPORT_EVERY);
    }
  }
}
