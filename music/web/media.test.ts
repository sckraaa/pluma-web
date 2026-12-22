import {expect, test} from 'vitest';
import {getMusicInput, getMusicName, isMusicMedia, makeMusicMedia, MusicItem} from '@components/plumaMusic/media';

const track = {kind: 'track', item: {id: 1, title: 'Life', performer: 'Zivert'}} as MusicItem;
const playlist = {kind: 'playlist', item: {id: 2, access_hash: '9', title: 'Dacha'}} as MusicItem;

test('what is sent names the item by its id, a track with its timecode', () => {
  expect(getMusicInput(makeMusicMedia(track, 72))).toEqual({_: 'inputMediaPlumaTrack', id: 1, start_ts: 72});
  expect(getMusicInput(makeMusicMedia(track))).toEqual({_: 'inputMediaPlumaTrack', id: 1, start_ts: undefined});
  // a timecode at the very start is one all the same
  expect((getMusicInput(makeMusicMedia(track, 0)) as any).start_ts).toBe(0);
  expect(getMusicInput(makeMusicMedia(playlist))).toEqual({
    _: 'inputMediaPlumaPlaylist',
    playlist: {_: 'inputPlumaMusicPlaylist', id: 2, access_hash: '9'}
  });
});

test('its name in a line of text, with a mark where there is no icon', () => {
  expect(getMusicName(makeMusicMedia(track))).toBe('Zivert — Life');
  expect(getMusicName(makeMusicMedia(playlist), true)).toBe('🎶 Dacha');
});

test('the media of the section are told from the others', () => {
  expect(isMusicMedia(makeMusicMedia(track))).toBe(true);
  expect(isMusicMedia({_: 'messageMediaEmpty'})).toBe(false);
  expect(isMusicMedia(undefined)).toBe(false);
});
