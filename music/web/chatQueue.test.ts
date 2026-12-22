import {expect, test, vi} from 'vitest';
import type {Message} from '@layer';
import {isFileTrack, sortPage, toChatEntry} from '@components/plumaMusic/chatQueue';
import {isMusicMid} from '@components/plumaMusic/message';

// * they bring up the whole app, and only the source of a queue needs them
vi.mock('@lib/apiManagerProxy', () => ({default: {}}));
vi.mock('@lib/rootScope', () => ({default: {}}));
vi.mock('@lib/accounts/bindManagersToAccount', () => ({bindManagersToSession: () => ({})}));

const message = (mid: number, media?: any) => ({_: 'message', mid, peerId: 7, media}) as unknown as Message.message;

test('a track plays in a message of its own and remembers where it came from', () => {
  const entry = toChatEntry(message(5, {_: 'messageMediaPlumaTrack', track: {id: 1}, start_ts: 72}), 3);
  expect(isMusicMid(entry.mid)).toBe(true);
  expect(entry.source).toEqual({peerId: 7, mid: 5, threadId: 3});
  expect(entry.startAt).toBe(72);
  expect(isFileTrack(entry.track)).toBe(false);
});

test('an audio file keeps its message; what is no music is no entry', () => {
  const document = {_: 'document', id: '9', type: 'audio', file_name: 'a.mp3', duration: 3, attributes: [] as any[]};
  const entry = toChatEntry(message(6, {_: 'messageMediaDocument', document}));
  expect(entry.mid).toBe(6);
  expect(entry.track.title).toBe('a.mp3');
  expect(isFileTrack(entry.track)).toBe(true);
  expect(toChatEntry(message(7, {_: 'messageMediaDocument', document: {...document, type: 'video'}}))).toBeUndefined();
  expect(toChatEntry(message(8))).toBeUndefined();
});

test('a page goes from older to newer, without the edge and what is beyond it', () => {
  const page = [9, 7, 5, 3].map((mid) => message(mid));
  expect(sortPage(page, 5, true).map(({mid}) => mid)).toEqual([7, 9]);
  expect(sortPage([...page, undefined], 7, false).map(({mid}) => mid)).toEqual([3, 5]);
});
