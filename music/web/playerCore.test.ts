import {afterEach, beforeEach, expect, test, vi} from 'vitest';
import type {Message} from '@layer';
import type {MyDocument} from '@appManagers/appDocsManager';
import type {MediaItem, MediaListLoader, MediaListLoaderFactory} from '@components/appMediaPlaybackController';
import {isMusicMid} from '@components/plumaMusic/message';
import {MusicPlayer, PlayerDeps} from '@components/plumaMusic/playerCore';
import {createEffect, createRoot} from 'solid-js';
import type {PlayerEntry, QueueSource} from '@components/plumaMusic/playerCore';
import type {Track} from '@components/plumaMusic/types';

const PEER = 7 as PeerId;

const track = (id: number, unavailable?: boolean) => ({
  _: 'plumaMusicTrack',
  pFlags: unavailable ? {unavailable: true} : {},
  id,
  title: 'Track ' + id,
  performer: 'Artist',
  duration: 200
}) as Track;

class FakeMedia extends EventTarget {
  public paused = true;
  public ended = false;
  public currentTime = 0;
  public duration = 200;
  public playbackRate = 1;
  public error: unknown = null;
  public isSeeking = false;
  public readyState = 4;

  public play() {
    this.paused = false;
    this.dispatchEvent(new Event('play'));
    this.dispatchEvent(new Event('playing'));
    return Promise.resolve();
  }

  public pause() {
    if(this.paused) return;
    this.paused = true;
    this.dispatchEvent(new Event('pause'));
  }
}

/** The part of upstream's controller the player uses: one media plays, the queue is asked what follows */
function createController() {
  const listeners: {[event: string]: ((...args: any[]) => void)[]} = {};
  const medias: {media: FakeMedia, message: Message.message}[] = [];
  let playing: FakeMedia, factory: MediaListLoaderFactory;
  const controller = {
    loader: undefined as MediaListLoader,
    get playing() {
      return playing;
    },
    get message() {
      return medias.find(({media}) => media === playing)?.message;
    },
    medias,
    addEventListener: (event: string, callback: (...args: any[]) => void) => {
      (listeners[event] ??= []).push(callback);
    },
    emit: (event: string, ...args: any[]) => listeners[event]?.forEach((callback) => callback(...args)),
    addMedia: ({message}: {message: Message.message}) => {
      const media = new FakeMedia();
      medias.push({media, message});
      media.addEventListener('play', () => {
        if(playing !== media) playing?.pause();
        playing = media;
      });
      return media;
    },
    setSearchContext: () => true,
    setTargets: (current: any, prev: any, next: any, loaderFactory: MediaListLoaderFactory) => {
      if(factory !== loaderFactory) {
        factory = loaderFactory;
        controller.loader = loaderFactory({} as any);
      }
      controller.loader.setCurrent(current);
    },
    resolveWaitingForLoadMedia: vi.fn(),
    pause: () => {
      playing?.pause();
      return true;
    },
    stop: vi.fn(),
    /** The end of the track, as the browser and the controller's onEnded go about it */
    end: () => {
      playing.paused = playing.ended = true;
      playing.dispatchEvent(new Event('pause'));
      const {loader} = controller;
      const next = loader.getNext(false).length ? loader.goRound(1) as unknown as MediaItem : undefined;
      if(!next) controller.emit('stop');
    }
  };
  return controller;
}

function setup(files: (id: number) => Promise<any> = (id) => Promise.resolve(id), autoplay = false) {
  const controller = createController();
  const getTrackFile = vi.fn((id: number) => files(id).then(() => ({track: track(id), doc: {id: 'doc' + id} as MyDocument})));
  const report = vi.fn(), notify = vi.fn(), getRadio = vi.fn(async() => [] as Track[]);
  const player = new MusicPlayer({
    controller: controller as unknown as PlayerDeps['controller'],
    getTrackFile: getTrackFile as PlayerDeps['getTrackFile'],
    getRadio,
    isAutoplay: () => autoplay,
    report,
    notify,
    createMessage: async(doc, mid) => ({_: 'message', mid, peerId: PEER, media: {document: doc}}) as unknown as Message.message,
    prepareDocument: () => Promise.resolve(),
    log: () => {}
  });
  return {player, controller, getTrackFile, report, notify, getRadio};
}

const settle = () => vi.advanceTimersByTimeAsync(0);
const failure = (type: string) => Promise.reject({type});

beforeEach(() => void vi.useFakeTimers());
afterEach(() => void vi.useRealTimers());

test('a track plays in a local message from its timecode, and the next one is asked for ahead', async() => {
  const {player, controller, getTrackFile, report} = setup();
  player.play([track(1), track(2), track(3)], 0, {startAt: 42});
  expect(player.state.status).toBe('preparing');
  await settle();
  expect(player.state.status).toBe('playing');
  expect(isMusicMid(controller.message.mid)).toBe(true);
  expect(controller.playing.currentTime).toBe(42);
  expect(getTrackFile.mock.calls.map(([id]) => id)).toEqual([1, 2]);
  expect(report.mock.calls).toEqual([[1, 42, 'playing']]);
});

test('the queue goes on at the end of a track and stops at its own', async() => {
  const {player, controller, getTrackFile, report} = setup();
  player.play([track(1), track(2)]);
  await settle();
  controller.end();
  await settle();
  expect(player.current.id).toBe(2);
  // the file was at hand: the server hears of the new track alone, and the file is asked for once
  expect(report.mock.calls.map(([id, , state]) => [id, state])).toEqual([[1, 'playing'], [2, 'playing']]);
  expect(getTrackFile).toHaveBeenCalledTimes(2);

  controller.end();
  await settle();
  expect(player.state.index).toBe(-1);
  expect(report.mock.lastCall).toEqual([2, expect.any(Number), 'stopped']);
});

test('a track being prepared is waited for, visibly, and asked for again', async() => {
  let ready = false;
  const {player, getTrackFile, notify} = setup((id) => ready ? Promise.resolve(id) : failure('MUSIC_TRACK_PREPARING'));
  player.play([track(1)]);
  await vi.advanceTimersByTimeAsync(4000);
  expect(player.state.status).toBe('preparing');
  expect(getTrackFile.mock.calls.length).toBeGreaterThan(1);
  ready = true;
  await vi.advanceTimersByTimeAsync(2000);
  expect(player.state.status).toBe('playing');
  expect(notify).not.toHaveBeenCalled();
});

test('a track that is prepared for too long is said to be so', async() => {
  const {player, notify} = setup(() => failure('MUSIC_TRACK_PREPARING'));
  player.play([track(1)]);
  await vi.advanceTimersByTimeAsync(4 * 60e3);
  expect(player.state.status).toBe('failed');
  expect(notify).toHaveBeenCalledWith('preparing');
});

test('another choice drops the one that was awaited', async() => {
  const {player, controller} = setup((id) => id === 1 ? failure('MUSIC_TRACK_PREPARING') : Promise.resolve(id));
  player.play([track(1)]);
  await settle();
  player.play([track(2)]);
  await vi.advanceTimersByTimeAsync(10e3);
  expect(player.current.id).toBe(2);
  expect(controller.medias).toHaveLength(1);
});

test('a tapped track the source lost says so; the queue goes past one', async() => {
  const {player, notify, controller} = setup((id) => id === 2 ? failure('MUSIC_TRACK_UNAVAILABLE') : Promise.resolve(id));
  player.play([track(1), track(2), track(3)], 1);
  await settle();
  expect(player.state.status).toBe('failed');
  expect(notify).toHaveBeenCalledWith('gone');
  expect(player.canPlay(track(2))).toBe(false);

  notify.mockClear();
  player.play([track(9, true)]);
  expect(notify).toHaveBeenCalledWith('gone');

  player.play([track(1), track(2), track(3)]);
  await settle();
  controller.end();
  await settle();
  expect(player.current.id).toBe(3);
});

test('a pause of the user is told, and one for the next track only when it is awaited', async() => {
  const {player, report} = setup((id) => id === 2 ? failure('MUSIC_TRACK_PREPARING') : Promise.resolve(id));
  player.play([track(1), track(2)]);
  await settle();
  player.toggle();
  expect(player.state.status).toBe('paused');
  expect(report.mock.lastCall[2]).toBe('paused');
  player.toggle();
  expect(report.mock.lastCall[2]).toBe('playing');

  player.next();
  await vi.advanceTimersByTimeAsync(1200);
  expect(player.state.status).toBe('preparing');
  expect(report.mock.lastCall.slice(0, 1)).toEqual([1]);
  expect(report.mock.lastCall[2]).toBe('paused');
});

test('a playing track is told of every minute', async() => {
  const {player, controller, report} = setup();
  player.play([track(1)]);
  await settle();
  controller.playing.currentTime = 61;
  controller.playing.dispatchEvent(new Event('timeupdate'));
  await vi.advanceTimersByTimeAsync(60e3);
  expect(report.mock.lastCall).toEqual([1, 61, 'playing']);
  expect(report).toHaveBeenCalledTimes(2);
  player.release();
  await vi.advanceTimersByTimeAsync(120e3);
  expect(report.mock.lastCall[2]).toBe('stopped');
  expect(report).toHaveBeenCalledTimes(3);
});

test('media that fails is asked for anew once, from its place', async() => {
  const {player, controller, getTrackFile, notify} = setup();
  player.play([track(1)]);
  await settle();
  controller.playing.currentTime = 90;
  controller.playing.dispatchEvent(new Event('timeupdate'));
  controller.playing.currentTime = controller.playing.readyState = 0;
  controller.playing.dispatchEvent(new Event('timeupdate'));
  controller.playing.dispatchEvent(new Event('error'));
  await settle();
  expect(getTrackFile).toHaveBeenCalledTimes(2);
  expect(controller.medias).toHaveLength(2);
  expect(controller.playing.currentTime).toBe(90);
  expect(player.state.status).toBe('playing');

  controller.playing.dispatchEvent(new Event('error'));
  await settle();
  expect(player.state.status).toBe('failed');
  expect(notify).toHaveBeenCalledWith('failed');
});

test('a radio goes on after its last track, without repeats', async() => {
  const {player, getRadio} = setup();
  getRadio.mockResolvedValue([track(1), track(4), track(5)]);
  player.play([track(1), track(2)], 0, {radio: true});
  await settle();
  expect(getRadio).toHaveBeenCalledWith(2);
  expect(player.state.entries.map(({track}) => track.id)).toEqual([1, 2, 4, 5]);
});

test('the rest of a list joins the queue it was asked for, and no other', async() => {
  const {player} = setup();
  let give: (tracks: Track[]) => void;
  const more = () => new Promise<Track[]>((resolve) => give = resolve);
  player.play([track(1)], 0, {more});
  give([track(2)]);
  await settle();
  expect(player.state.entries).toHaveLength(2);

  player.play([track(1)], 0, {more});
  const late = give;
  player.play([track(3)]);
  late([track(2)]);
  await settle();
  expect(player.state.entries.map(({track}) => track.id)).toEqual([3]);
});

test('tracks are put next and last', async() => {
  const {player} = setup();
  player.play([track(1), track(2)]);
  player.enqueue([track(3)], true);
  player.enqueue([track(4)], false);
  expect(player.state.entries.map(({track}) => track.id)).toEqual([1, 3, 2, 4]);
  expect(new Set(player.state.entries.map(({mid}) => mid)).size).toBe(4);
});

test('another sound ends the waiting; closing the player forgets the queue', async() => {
  const {player, controller} = setup(() => failure('MUSIC_TRACK_PREPARING'));
  player.play([track(1)]);
  await settle();
  controller.emit('singleMedia');
  expect(player.state.status).toBe('paused');
  controller.emit('stop');
  expect(player.current).toBeUndefined();
});

/** The music of a chat: a track, an audio file and a track with a timecode, as chatQueue.ts names them */
const chatEntry = (mid: number, startAt?: number): PlayerEntry => ({
  mid: -2e9 - mid,
  track: track(mid),
  source: {peerId: PEER, mid},
  startAt
});
const fileEntry = (mid: number): PlayerEntry => ({
  mid,
  track: {...track(mid), id: 'file' + mid},
  source: {peerId: PEER, mid},
  message: {_: 'message', mid, peerId: PEER} as unknown as Message.message
});
const chat = (...entries: PlayerEntry[]): QueueSource => async(edge, after) => {
  const at = entries.findIndex((entry) => entry.source.mid === edge.source.mid);
  return after ? entries.slice(at + 1) : entries.slice(0, at);
};

test('a message plays from its timecode among the music of its chat', async() => {
  const {player, controller} = setup();
  const source = chat(chatEntry(1), chatEntry(2, 72), chatEntry(3));
  player.playEntry(chatEntry(2, 72), source);
  expect(player.isMessageCurrent(PEER, 2)).toBe(true);
  await settle();
  expect(controller.playing.currentTime).toBe(72);
  expect(player.state.entries.map(({source}) => source.mid)).toEqual([1, 2, 3]);
  expect(player.state.index).toBe(1);

  controller.end();
  await settle();
  expect(player.isMessageCurrent(PEER, 3)).toBe(true);
  // closed, no message is the one that plays: its line goes back to the timecode
  player.release();
  expect(player.isMessageCurrent(PEER, 3)).toBe(false);
});

test('an audio file between the tracks plays in its own message, and is no track of the section', async() => {
  const {player, controller, getTrackFile, report} = setup();
  player.playEntry(chatEntry(1), chat(chatEntry(1), fileEntry(2), chatEntry(3)));
  await settle();
  controller.end();
  await settle();
  expect(controller.message.mid).toBe(2);
  expect(player.state.status).toBe('playing');
  // the server is asked for no file, and hears that the track before has stopped
  expect(getTrackFile.mock.calls.map(([id]) => id)).not.toContain('file2');
  expect(report.mock.lastCall).toEqual([1, expect.any(Number), 'stopped']);

  controller.end();
  await settle();
  expect(player.isMessageCurrent(PEER, 3)).toBe(true);
  expect(report.mock.lastCall).toEqual([3, 0, 'playing']);
});

test('messages deleted from the chat leave the queue, the one that plays stays in it', async() => {
  const {player} = setup();
  player.playEntry(chatEntry(2), chat(chatEntry(1), chatEntry(2), chatEntry(3)));
  await settle();
  player.remove(({source}) => source.mid !== 3);
  expect(player.state.entries.map(({source}) => source.mid)).toEqual([2, 3]);
  expect(player.isMessageCurrent(PEER, 2)).toBe(true);
});

test('what follows is put in another order, and any of it can be gone to', async() => {
  const {player} = setup();
  player.play([track(1), track(2), track(3), track(4)], 1);
  await settle();
  const [, , third, fourth] = player.state.entries;
  player.reorderNext([fourth.mid, third.mid]);
  expect(player.state.entries.map(({track}) => track.id)).toEqual([1, 2, 4, 3]);
  player.goTo(third.mid);
  await settle();
  expect(player.current.id).toBe(3);
});

test('after the last track autoplay goes on with a radio, unless it is off', async() => {
  const {player, getRadio} = setup(undefined, true);
  getRadio.mockResolvedValue([track(2), track(3)]);
  player.play([track(1), track(2)]);
  await settle();
  expect(getRadio).not.toHaveBeenCalled();
  player.next();
  await settle();
  // what has played is not played again
  expect(player.state.entries.map(({track, auto}) => [track.id, !!auto])).toEqual([[1, false], [2, false], [3, true]]);

  const off = setup();
  off.player.play([track(1)]);
  await settle();
  expect(off.getRadio).not.toHaveBeenCalled();
});

test('a file of this device plays from its own address, opened each time', async() => {
  const {player, controller, getTrackFile} = setup();
  getTrackFile.mockImplementation(async(id: number) => ({track: track(id), doc: {id: 'doc' + id} as MyDocument, url: 'blob:' + id}));
  player.play([track(1)]);
  await settle();
  expect((controller.playing as unknown as HTMLMediaElement).src).toBe('blob:1');
  expect(controller.resolveWaitingForLoadMedia).not.toHaveBeenCalled();
  player.play([track(1)]);
  await settle();
  expect(getTrackFile).toHaveBeenCalledTimes(2);
});

test('the line moved while a track is awaited is where it starts', async() => {
  const {player, controller} = setup();
  player.play([track(1)]);
  player.seek(50);
  await settle();
  expect(controller.playing.currentTime).toBe(50);
});

test('what came with the file is seen by those who show the track', async() => {
  const {player, getTrackFile} = setup();
  getTrackFile.mockImplementation(async(id: number) => ({
    track: {...track(id), pFlags: {has_clip: true}} as Track,
    doc: {id: 'doc' + id} as MyDocument
  }));
  const listed = track(1);
  const seen: boolean[] = [];
  const dispose = createRoot((dispose) => {
    createEffect(() => seen.push(!!player.current?.pFlags.has_clip));
    return dispose;
  });
  player.play([listed]);
  await settle();
  dispose();
  expect(seen[seen.length - 1]).toBe(true);
  // the list it was played from keeps its own
  expect(listed.pFlags.has_clip).toBeUndefined();
});
