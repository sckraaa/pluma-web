import {afterEach, beforeEach, expect, test, vi} from 'vitest';
import {createPreview, PreviewDeps} from '@components/plumaMusic/preview';
import type {Track} from '@components/plumaMusic/types';

const track = {id: 1} as Track;

function setup(options: {isCurrent?: boolean, status?: string, file?: () => Promise<any>} = {}) {
  const media = {currentTime: 0, src: '', play: vi.fn(async() => {}), pause: vi.fn(), load: vi.fn(), removeAttribute: vi.fn()};
  const player = {
    isCurrent: () => !!options.isCurrent,
    seek: vi.fn(),
    resume: vi.fn(),
    state: {status: options.status ?? 'playing'},
    waitForFile: vi.fn(options.file ?? (async() => ({doc: {}})))
  };
  const giveBack = vi.fn(), notify = vi.fn();
  const takeTurn = vi.fn(() => giveBack);
  const preview = createPreview(track, {
    player,
    createMedia: () => media,
    createMessage: async() => ({}),
    getURL: async() => 'stream/1',
    takeTurn,
    prepare: () => {},
    notify,
    log: () => {}
  } as unknown as PreviewDeps);
  return {preview, media, player, giveBack, takeTurn, notify};
}

beforeEach(() => void vi.useFakeTimers());
afterEach(() => void vi.useRealTimers());

test('the track that plays is rewound, and nothing is left to bring back', async() => {
  const {preview, player, takeTurn, giveBack} = setup({isCurrent: true});
  preview.seek(30);
  preview.seek(40);
  await vi.advanceTimersByTimeAsync(200);
  expect(player.seek.mock.calls).toEqual([[40]]);
  expect(player.resume).toHaveBeenCalled();
  preview.end();
  expect(takeTurn).not.toHaveBeenCalled();
  expect(giveBack).not.toHaveBeenCalled();
});

test('another track plays from the place, and what played comes back once', async() => {
  const {preview, media, giveBack, player} = setup();
  preview.seek(30);
  await vi.advanceTimersByTimeAsync(0);
  expect([media.src, media.currentTime]).toEqual(['stream/1', 30]);
  preview.seek(90);
  await vi.advanceTimersByTimeAsync(200);
  expect(media.currentTime).toBe(90);
  preview.end();
  preview.end();
  expect(media.pause).toHaveBeenCalled();
  expect(giveBack).toHaveBeenCalledTimes(1);
  expect(player.resume).not.toHaveBeenCalled();
});

test('a track that was still awaited is awaited again', async() => {
  const {preview, player} = setup({status: 'preparing'});
  preview.seek(30);
  await vi.advanceTimersByTimeAsync(0);
  preview.end();
  expect(player.resume).toHaveBeenCalledTimes(1);
});

test('closed before the file came, it takes no turn', async() => {
  let come: (file: any) => void;
  const {preview, takeTurn} = setup({file: () => new Promise((resolve) => come = resolve)});
  preview.seek(30);
  await vi.advanceTimersByTimeAsync(0);
  expect(preview.waits()).toBe(true);
  preview.end();
  come({doc: {}});
  await vi.advanceTimersByTimeAsync(0);
  expect(takeTurn).not.toHaveBeenCalled();
});

test('a track that does not come is told of', async() => {
  const {preview, notify} = setup({file: () => Promise.reject({type: 'MUSIC_UNAVAILABLE'})});
  preview.seek(30);
  await vi.advanceTimersByTimeAsync(0);
  expect(notify).toHaveBeenCalledWith('unavailable');
  expect(preview.waits()).toBe(false);
});
