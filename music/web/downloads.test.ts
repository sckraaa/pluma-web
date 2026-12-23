import {afterEach, beforeEach, expect, test, vi} from 'vitest';
import {DownloadsDeps, MusicDownloads} from '@components/plumaMusic/downloads';
import type {Album, Playlist, Track} from '@components/plumaMusic/types';

const track = (id: number) => ({id, title: 'Track ' + id}) as Track;
const album = {kind: 'album', item: {id: 5} as Album} as const;
const playlist = {kind: 'playlist', item: {id: 5} as Playlist} as const;

function setup(files = new Map<string, any>()) {
  const deps = {
    userId: () => 1,
    storage: {
      getFile: vi.fn(async(name: string, method?: string) => {
        if(!files.has(name)) throw {type: 'NO_ENTRY_FOUND'};
        return method === 'json' ? JSON.parse(await (files.get(name) as Blob).text()) : files.get(name);
      }),
      saveFile: vi.fn(async(name: string, blob: Blob) => void files.set(name, blob)),
      delete: vi.fn(async(name: string) => files.delete(name))
    },
    getTrackFile: vi.fn(async(id: number) => ({track: track(id), doc: {id: 'doc' + id}})),
    download: vi.fn(async() => new Blob(['music'])),
    getLyrics: vi.fn(async(id: number) => ({synced: false, lines: [{text: 'Words of ' + id}]})),
    uncache: vi.fn(),
    onChange: vi.fn(),
    log: vi.fn()
  };
  return {downloads: new MusicDownloads(deps as unknown as DownloadsDeps), deps, files};
}

const settle = async(ms = 0) => {
  for(let i = 0; i < 30; ++i) await vi.advanceTimersByTimeAsync(ms / 30);
};
const states = async(downloads: MusicDownloads) => (await downloads.getStatuses()).map(({id, status}) => id + ' ' + status.state);

beforeEach(() => void vi.useFakeTimers({toFake: ['setTimeout', 'clearTimeout', 'Date']}));
afterEach(() => void vi.useRealTimers());

test('a list is fetched two tracks at a time, and kept by the track with its document', async() => {
  const {downloads, deps, files} = setup();
  let active = 0, most = 0;
  deps.download.mockImplementation(async() => {
    most = Math.max(most, ++active);
    await new Promise((resolve) => setTimeout(resolve, 10));
    --active;
    return new Blob(['music']);
  });
  await downloads.add([1, 2, 3, 4, 5].map(track), album);
  await settle(900);
  expect(most).toBe(2);
  expect(await states(downloads)).toEqual(['1 done', '2 done', '3 done', '4 done', '5 done']);
  expect(files.has('1_3')).toBe(true);
  expect(deps.uncache).toHaveBeenCalledTimes(5);
  expect(await downloads.get(3)).toMatchObject({fileName: '1_3', doc: {id: 'doc3'}});
  expect((await downloads.getAll()).size).toBe(25);
});

test('a track being prepared is waited for; one that is lost says so and is not asked again by itself', async() => {
  const {downloads, deps} = setup();
  let asked = 0;
  deps.getTrackFile.mockImplementation(async(id: number) => {
    if(id === 2) throw {type: 'MUSIC_TRACK_UNAVAILABLE'};
    if(++asked < 3) throw {type: 'MUSIC_TRACK_PREPARING'};
    return {track: track(id), doc: {id: 'doc' + id}};
  });
  await downloads.add([track(1), track(2)]);
  await settle(9000);
  expect(await states(downloads)).toEqual(['1 done', '2 failed']);
  expect(deps.onChange).toHaveBeenCalledWith([{id: '2', status: {state: 'failed', error: 'gone'}}]);
});

test('the limit stops the rest, is remembered, and what did not fit comes when asked again', async() => {
  const {downloads, deps, files} = setup();
  deps.getTrackFile.mockImplementation(async(id: number) => ({track: track(id), doc: {id: 'doc' + id, size: 5}}));
  await downloads.setLimit(12);
  await downloads.add([1, 2, 3, 4].map(track));
  await settle(300);
  expect(await states(downloads)).toEqual(['1 done', '2 done', '3 failed', '4 failed']);
  expect(deps.onChange).toHaveBeenCalledWith(['3', '4'].map((id) => ({id, status: {state: 'failed', error: 'limit'}})));

  const again = setup(files);
  expect(await states(again.downloads)).toEqual(['1 done', '2 done', '3 failed', '4 failed']);
  expect(await again.downloads.getAll()).toMatchObject({size: 10, limit: 12});
  await again.downloads.setLimit(0);
  await again.downloads.add([3, 4].map(track));
  await settle(300);
  expect(await states(again.downloads)).toEqual(['1 done', '2 done', '3 done', '4 done']);
});

test('no room for a file is told apart', async() => {
  const {downloads, deps} = setup();
  const {saveFile} = deps.storage;
  const save = saveFile.getMockImplementation();
  saveFile.mockImplementation(async(name, blob) => {
    if(name === '1_1') throw Object.assign(new Error(), {name: 'QuotaExceededError'});
    return save(name, blob);
  });
  await downloads.add([track(1)]);
  await settle();
  expect(deps.onChange).toHaveBeenLastCalledWith([{id: '1', status: {state: 'failed', error: 'space'}}]);
});

test('a track goes with the last of what it is kept for', async() => {
  const {downloads, files} = setup();
  await downloads.add([track(1), track(2)], album);
  await downloads.add([track(2), track(3)], playlist);
  await settle();
  await downloads.removeList(album);
  expect(await states(downloads)).toEqual(['2 done', '3 done']);
  expect([files.has('1_1'), files.has('1_2')]).toEqual([false, true]);
  await downloads.remove([2, 3]);
  expect((await downloads.getAll()).lists).toEqual([]);
  expect([...files.keys()]).toEqual(['1_index']);
});

test('one taken back while it is fetched leaves nothing behind', async() => {
  const {downloads, deps, files} = setup();
  let come: (blob: Blob) => void;
  deps.download.mockImplementation(() => new Promise<Blob>((resolve) => come = resolve));
  await downloads.add([track(1)]);
  await settle();
  await downloads.remove([1]);
  come(new Blob(['music']));
  await settle();
  expect(files.has('1_1')).toBe(false);
  expect(await states(downloads)).toEqual([]);
});

test('what the last session did not finish goes on', async() => {
  const first = setup();
  first.deps.download.mockImplementation(() => new Promise<Blob>(() => {}));
  await first.downloads.add([track(1)]);
  const {downloads} = setup(first.files);
  expect(await states(downloads)).toEqual(['1 loading']);
  await settle();
  expect(await states(downloads)).toEqual(['1 done']);
});

test('one taken back and asked for again while it comes is kept', async() => {
  const {downloads, deps, files} = setup();
  let come: (blob: Blob) => void;
  deps.download.mockImplementation(() => new Promise<Blob>((resolve) => come = resolve));
  await downloads.add([track(1)]);
  await settle();
  await downloads.remove([1]);
  await downloads.add([track(1)]);
  expect(await states(downloads)).toEqual(['1 loading']);
  await settle();
  expect(deps.download).toHaveBeenCalledTimes(1);
  come(new Blob(['music']));
  await settle();
  expect(await states(downloads)).toEqual(['1 done']);
  expect(files.has('1_1')).toBe(true);
});

test('an index that did not open is not taken for an empty one', async() => {
  const first = setup();
  await first.downloads.add([track(1)]);
  await settle();
  const {downloads, deps, files} = setup(first.files);
  deps.storage.getFile.mockImplementationOnce(async() => {
    throw {type: 'STORAGE_OFFLINE'};
  });
  await expect(downloads.add([track(2)])).rejects.toMatchObject({type: 'STORAGE_OFFLINE'});
  expect(await files.get('1_index').text()).toContain('Track 1');
  await downloads.add([track(2)]);
  await settle();
  expect(await states(downloads)).toEqual(['1 done', '2 done']);
});

test('a whole library goes one by one, and spares what the server has to fetch', async() => {
  const {downloads, deps} = setup();
  const tracks = Array.from({length: 60}, (_, i) => track(i + 1));
  // * the server has the first five at hand, and fetches the rest
  deps.getTrackFile.mockImplementation(async(id: number) => {
    if(id > 5) await new Promise((resolve) => setTimeout(resolve, 3000));
    return {track: track(id), doc: {id: 'doc' + id}};
  });
  const liked = {kind: 'liked', item: {id: 'all'}} as const;
  await downloads.add(tracks, liked);
  await settle(1500);
  expect(await downloads.getListState(liked)).toMatchObject({total: 60, done: 5, waiting: 55, isStopped: false});
  await settle(30000);
  // * ten seconds from the start of one to the start of the next
  expect(deps.getTrackFile.mock.calls.length).toBeGreaterThanOrEqual(8);
  expect(deps.getTrackFile.mock.calls.length).toBeLessThanOrEqual(9);

  await downloads.stopList(liked);
  await settle(15000);
  const asked = deps.getTrackFile.mock.calls.length;
  const state = await downloads.getListState(liked);
  expect(state).toMatchObject({waiting: 0, isStopped: true});
  expect(state.done).toBe(state.total);
  await settle(30000);
  expect(deps.getTrackFile.mock.calls.length).toBe(asked);

  // * asked for again, it goes on with what is not here, and is deleted as a whole
  await downloads.add(tracks, liked);
  expect(await downloads.getListState(liked)).toMatchObject({total: 60, isStopped: false});
  await downloads.removeList(liked);
  await settle(9000);
  expect(await states(downloads)).toEqual([]);
  expect(await downloads.getListState(liked)).toBeUndefined();
});

test('the words of a kept track are there without a network, and go with it', async() => {
  const {downloads, deps, files} = setup();
  await downloads.add([track(1)]);
  await settle();
  expect(files.has('1_1_lyrics')).toBe(true);
  deps.getLyrics.mockRejectedValue({type: 'NETWORK_ERROR'});
  expect(await downloads.getLyrics(1)).toEqual({synced: false, lines: [{text: 'Words of 1'}]});
  await expect(downloads.getLyrics(2)).rejects.toMatchObject({type: 'NETWORK_ERROR'});
  // * the better ones come behind the kept
  deps.getLyrics.mockResolvedValue({synced: false, lines: [{text: 'Better'}]});
  await downloads.getLyrics(1);
  await settle();
  expect((await downloads.getLyrics(1)).lines[0].text).toBe('Better');
  await downloads.remove([1]);
  expect([...files.keys()]).toEqual(['1_index']);
});
