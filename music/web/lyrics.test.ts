import {expect, test} from 'vitest';
import {lineAt} from '@components/plumaMusic/lyrics';

const lines = [1, 5, 5, 9].map((time) => ({time, text: ''}));

test('the line sung is the last that has begun', () => {
  expect(lineAt(lines, 0)).toBe(-1);
  expect(lineAt(lines, 1)).toBe(0);
  expect(lineAt(lines, 6)).toBe(2);
  expect(lineAt(lines, 100)).toBe(3);
  expect(lineAt([], 3)).toBe(-1);
});
