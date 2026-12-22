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
/** A radio goes on: more of it is asked for when this many tracks are left */
const RADIO_AHEAD = 3;
/** Seconds a track plays after its file was asked for anew until that counts as mended */
const RETRY_PROVED = 10;

type TrackFile = {track: Track, doc: MyDocument};

export type PlayerDeps = {
  controller: Pick<AppMediaPlaybackController, 'addMedia' | 'addEventListener' | 'setSearchContext' | 'setTargets' |
    'resolveWaitingForLoadMedia' | 'pause' | 'stop'>,
  getTrackFile: (id: MusicId) => Promise<TrackFile>,
  getRadio: (seed: MusicId) => Promise<Track[]>,
  report: (id: MusicId, position: number, state: PlaybackState) => void,
  createMessage: (doc: MyDocument, mid: number) => Promise<Message.message>,
  /** Downloads a document the browser cannot stream; resolves at once for one it can */
  prepareDocument: (doc: MyDocument) => Promise<unknown>,
  /** Tells the user why a track did not start */
  notify: (error: MusicError) => void,
  log: (...args: any[]) => void
};

export type PlayerStatus = 'idle' | 'preparing' | 'playing' | 'paused' | 'failed';

export type PlayerState = {
  entries: QueueEntry<Track>[],
  /** The entry that plays or is about to; -1 with no queue */
  index: number,
  status: PlayerStatus,
  /** The track plays but waits for its next bytes */
  buffering: boolean,
  /** The tracks the source turned out to have lost, by id */
  gone: Record<string, true>,
  /** The element of the current track, while there is one */
  media: HTMLMediaElement | undefined,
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

const toEntries = (tracks: Track[]): QueueEntry<Track>[] => tracks.map((track) => ({mid: nextMusicMid(), track}));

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
  private radio = false;
  private extending: Promise<void>;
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
      loaded: false
    });

    deps.controller.addEventListener('play', ({message, media}) => this.onControllerPlay(message.mid, media));
    // * another sound takes the turn (a voice message being recorded, a video opened)
    deps.controller.addEventListener('singleMedia', () => this.cancelPreparing());
    deps.controller.addEventListener('stop', () => this.release());
  }

  private loaderFactory: MediaListLoaderFactory = () => {
    return this.loader = new QueueListLoader(this);
  };

  public get current(): Track | undefined {
    return this.state.entries[this.state.index]?.track;
  }

  public canPlay = (track: Track) => {
    return !track.pFlags.unavailable && !this.state.gone['' + track.id];
  };

  public isCurrent(id: MusicId) {
    return this.current?.id === id;
  }

  // --- The queue ---

  public play(tracks: Track[], index = 0, {startAt = 0, radio = false, more}: PlayOptions = {}) {
    const track = tracks[index];
    if(!track) {
      return;
    }

    if(!this.canPlay(track)) {
      this.deps.notify('gone');
      return;
    }

    this.radio = radio;
    this.setState('entries', toEntries(tracks));
    const queue = ++this.queue;
    more?.().then((rest) => {
      if(queue === this.queue && rest.length) this.append(toEntries(rest));
    }, (err) => {
      this.deps.log('the rest of the list did not load', err);
    });
    return this.load(index, {startAt});
  }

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

  private append(entries: QueueEntry<Track>[]) {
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
    const at = next ? this.state.index + 1 : this.state.entries.length;
    this.setState('entries', (old) => [...old.slice(0, at), ...entries, ...old.slice(at)]);
    this.fetchNext();
  }

  public getSide(after: boolean, withOther: boolean): MediaItem[] {
    const {entries, index} = this.state;
    return sideOfQueue(entries, index, after, withOther, this.canPlay).map((entry) => this.toItem(entry));
  }

  private toItem({mid}: QueueEntry<Track>): MediaItem {
    return {peerId: this.peerId, mid};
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

  public toggle() {
    const {status, index, media} = this.state;
    if(index < 0) {
      return;
    }

    if(status === 'preparing') {
      this.cancelPreparing();
    } else if(!media) {
      this.load(index, {startAt: this.position});
    } else if(media.paused) {
      this.playMedia(media);
    } else {
      media.pause();
    }
  }

  /** Forgets the queue: the player was closed, or plays something else */
  public release() {
    ++this.turn;
    this.report('stopped');
    this.detach();
    ++this.queue;
    this.files.clear();
    this.radio = false;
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
    entry.file.catch(() => {
      if(this.files.get(key) === entry) this.files.delete(key);
    });
    return entry.file;
  }

  /** The file, waited for while the server prepares it; nothing when `isWanted` stops being so */
  private async waitForFile(track: Track, isWanted: () => boolean, fresh?: boolean): Promise<TrackFile | undefined> {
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

  private async load(index: number, {startAt = 0, step = 0, fresh = false}: {startAt?: number, step?: number, fresh?: boolean} = {}) {
    const turn = ++this.turn;
    const isWanted = () => turn === this.turn;
    const entry = this.state.entries[index];
    const {track} = entry;

    // * what played is silent while the next one is prepared
    this.detach();
    this.deps.controller.pause();
    this.position = startAt;
    this.setState({index, status: 'preparing', buffering: false});
    this.extendRadio();

    let message: Message.message;
    let paused: number;
    try {
      // * a file at hand follows at once, and the server is told of the new track alone
      paused = window.setTimeout(() => this.report('paused'), 1000);
      const file = await this.waitForFile(track, isWanted, fresh);
      if(!file) return;
      await this.deps.prepareDocument(file.doc);
      message = await this.deps.createMessage(file.doc, entry.mid);
      if(!isWanted()) return;
    } catch(err) {
      if(isWanted()) this.onLoadError(index, err, step);
      return;
    } finally {
      clearTimeout(paused);
    }

    this.start(message, startAt);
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

  private start(message: Message.message, startAt: number) {
    const {controller} = this.deps;
    const {mid, peerId} = message;
    this.peerId = peerId;
    const media = controller.addMedia({message, autoload: false, clean: true});
    this.attach(media);

    controller.setSearchContext({peerId: NULL_PEER_ID, inputFilter: {_: 'inputMessagesFilterEmpty'}, useSearch: false});
    controller.setTargets({peerId, mid}, undefined, undefined, this.loaderFactory);
    controller.resolveWaitingForLoadMedia(peerId, mid);
    if(startAt) setCurrentTime(media, startAt);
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

    const {track} = unwrap(entries[to]);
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

  private extendRadio() {
    const {entries, index} = this.state;
    if(!this.radio || this.extending || entries.length - index > RADIO_AHEAD) return;

    const seed = entries[entries.length - 1].track.id;
    const {queue} = this;
    this.extending = this.deps.getRadio(seed).then((tracks) => {
      // * another queue meanwhile
      if(queue !== this.queue) return;

      const known = new Set(this.state.entries.map(({track}) => '' + track.id));
      const more = tracks.filter(({id}) => !known.has('' + id));
      if(more.length) this.append(toEntries(more));
    }, (err) => {
      // * the next track asks again
      this.deps.log('the radio did not go on', err);
    }).finally(() => {
      this.extending = undefined;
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
    if(this.retried?.mid === entry.mid) {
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

  private onControllerPlay(mid: number, media: HTMLMediaElement) {
    // * told a task late: what was paused meanwhile, for the next track, does not come back
    if(this.state.media === media || media.paused) return;

    const index = isMusicMid(mid) ? this.state.entries.findIndex((entry) => entry.mid === mid) : -1;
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
