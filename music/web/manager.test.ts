import {afterEach, beforeEach, expect, test, vi} from 'vitest';
import AppPlumaMusicManager from '@components/plumaMusic/manager';
import type {Playlist} from '@components/plumaMusic/types';

function setup(answer: (method: string, params: any) => any) {
  const manager = new AppPlumaMusicManager();
  const invokeApi = vi.fn(async(method: string, params: any, options?: any) => answer(method, params));
  const updates: {[name: string]: () => void} = {};
  const dispatchEvent = vi.fn();
  Object.assign(manager, {
    apiManager: {invokeApi},
    apiUpdatesManager: {addMultipleEventsListeners: (listeners: typeof updates) => Object.assign(updates, listeners)},
    appPhotosManager: {savePhoto: (photo: any) => photo},
    appDocsManager: {saveDoc: vi.fn((doc: any) => doc)},
    appUsersManager: {saveApiUsers: vi.fn()},
    rootScope: {dispatchEvent},
    log: {error: vi.fn()}
  });
  (manager as any).after();
  return {manager, invokeApi, updates, dispatchEvent};
}

const items = (hash: number, tracks: any[] = []) => ({
  _: 'plumaMusic.items', count: tracks.length, tracks, albums: [] as any[], artists: [] as any[], playlists: [] as any[], hash
});

beforeEach(() => void vi.useFakeTimers());
afterEach(() => void vi.useRealTimers());

test('a list is asked for by its hash and kept when it did not change', async() => {
  const {manager, invokeApi} = setup((method, {hash}) => hash === 5 ? {_: 'plumaMusic.itemsNotModified'} : items(5, [{id: 1}]));
  const first = await manager.getLibrary('tracks');
  const second = await manager.getLibrary('tracks');
  expect(second).toBe(first);
  expect(invokeApi.mock.calls.map(([, params]) => params.hash)).toEqual([0, 5]);
  // another page has a hash of its own
  await manager.getLibrary('tracks', '50');
  expect(invokeApi.mock.lastCall[1].hash).toBe(0);
});

test('a change of the library is told to the tabs, here and from another device', async() => {
  const {manager, updates, dispatchEvent} = setup(() => true);
  await manager.saveToLibrary({kind: 'track', item: {id: 3} as any}, true);
  expect(dispatchEvent).toHaveBeenCalledWith('pluma_music_library', undefined);
  updates.updatePlumaMusicLibrary();
  expect(dispatchEvent).toHaveBeenCalledTimes(2);
});

test('what is saved is named by its kind; a playlist with its access hash', async() => {
  const {manager, invokeApi} = setup(() => true);
  await manager.saveToLibrary({kind: 'playlist', item: {id: 4, access_hash: '9'} as Playlist});
  expect(invokeApi.mock.lastCall[1]).toEqual({
    unsave: undefined,
    item: {_: 'inputPlumaMusicItemPlaylist', playlist: {_: 'inputPlumaMusicPlaylist', id: 4, access_hash: '9'}}
  });
});

test('the document of a track can be asked for anew by its reference', async() => {
  const {manager, invokeApi} = setup(() => ({track: {id: 6}, document: {id: 'd'}}));
  const {doc} = await manager.getTrackFile(6);
  expect(doc.id).toBe('d');
  expect((manager as any).appDocsManager.saveDoc).toHaveBeenCalledWith({id: 'd'}, {type: 'plumaTrack', trackId: 6});
  expect(invokeApi.mock.lastCall[1].quality).toEqual({_: 'plumaMusicQualityHigh'});
});

test('of the reports that wait only the last goes, and a flood is waited out', async() => {
  let flood = true;
  const {manager, invokeApi} = setup(() => {
    if(flood) {
      flood = false;
      throw {type: 'FLOOD_WAIT_3'};
    }

    return true;
  });
  const report = (id: number, state: 'playing' | 'paused' | 'stopped', player = 'a') => manager.reportPlayback({player, id, position: 1.7, state});
  report(1, 'playing');
  await vi.advanceTimersByTimeAsync(1000);
  report(2, 'playing');
  report(3, 'playing');
  await vi.advanceTimersByTimeAsync(3000);
  expect(invokeApi.mock.calls.map(([, params]) => params.id)).toEqual([1, 3]);
  expect(invokeApi.mock.lastCall[1]).toEqual({id: 3, position: 1, state: {_: 'plumaMusicPlaybackPlaying'}});

  // a pause of a tab that is not the one playing is not told
  report(9, 'paused', 'b');
  await vi.advanceTimersByTimeAsync(0);
  expect(invokeApi).toHaveBeenCalledTimes(2);
  report(3, 'paused');
  await vi.advanceTimersByTimeAsync(0);
  expect(invokeApi.mock.lastCall[1].state).toEqual({_: 'plumaMusicPlaybackPaused'});
});
