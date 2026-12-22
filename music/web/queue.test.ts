import {expect, test} from 'vitest';
import {followingInQueue, jumpInQueue, shuffle, sideOfQueue} from '@components/plumaMusic/queue';

const entries = ['a', 'b', 'gone', 'c'].map((track, index) => ({mid: -index, track}));
const canPlay = (track: string) => track !== 'gone';
const names = (found: typeof entries) => found.map(({track}) => track).join();

test('a jump goes past a track that is gone and round the end', () => {
  expect(jumpInQueue(entries, 1, 1, canPlay)).toBe(3);
  expect(jumpInQueue(entries, 3, 1, canPlay)).toBe(0);
  expect(jumpInQueue(entries, 0, -1, canPlay)).toBe(3);
  expect(jumpInQueue(entries, 0, 2, canPlay)).toBe(3);
});

test('a jump with nowhere to go', () => {
  expect(jumpInQueue(entries.slice(0, 1), 0, 1, canPlay)).toBe(-1);
  expect(jumpInQueue([], -1, 1, canPlay)).toBe(-1);
  expect(jumpInQueue(entries.slice(1, 3), 0, 1, canPlay)).toBe(-1);
});

test('what follows stops at the end of the queue', () => {
  expect(followingInQueue(entries, 1, canPlay)).toBe(3);
  expect(followingInQueue(entries, 3, canPlay)).toBe(-1);
});

test('the sides of the queue as the player asks for them', () => {
  expect(names(sideOfQueue(entries, 1, true, false, canPlay))).toBe('c');
  expect(names(sideOfQueue(entries, 1, true, true, canPlay))).toBe('c,a');
  expect(names(sideOfQueue(entries, 1, false, false, canPlay))).toBe('a');
  expect(names(sideOfQueue(entries, 1, false, true, canPlay))).toBe('c,a');
});

test('a shuffle keeps every track and leaves the list as it was', () => {
  const list = [1, 2, 3, 4];
  const shuffled = shuffle(list, () => 0);
  expect(shuffled).toEqual([2, 3, 4, 1]);
  expect(list).toEqual([1, 2, 3, 4]);
});
