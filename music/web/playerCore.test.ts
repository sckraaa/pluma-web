import {afterEach, beforeEach, expect, test, vi} from 'vitest';
import type {Message} from '@layer';
import type {MyDocument} from '@appManagers/appDocsManager';
import type {MediaItem, MediaListLoader, MediaListLoaderFactory} from '@components/appMediaPlaybackController';
import {isMusicMid} from '@components/plumaMusic/message';
import {MusicPlayer, PlayerDeps} from '@components/plumaMusic/playerCore';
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

function setup(files: (id: number) => Promise<any> = (id) => Promise.resolve(id)) {
  const controller = createController();
  const getTrackFile = vi.fn((id: number) => files(id).then(() => ({track: track(id), doc: {id: 'doc' + id} as MyDocument})));
  const report = vi.fn(), notify = vi.fn(), getRadio = vi.fn(async() => [] as Track[]);
  const player = new MusicPlayer({
    controller: controller as unknown as PlayerDeps['controller'],
    getTrackFile: getTrackFile as PlayerDeps['getTrackFile'],
    getRadio,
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
