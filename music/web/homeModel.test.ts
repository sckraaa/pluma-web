import {expect, test} from 'vitest';
import {getLatest, inColumns, isHomeEmpty, readHome} from '@components/plumaMusic/homeModel';
import {FAMILIES, getColorsAt, getColorsOf, ROW_STARTS} from '@components/plumaMusic/palette';
import {isMusicShown} from '@components/plumaMusic/schema';
import type {Album, Artist, Section, Track} from '@components/plumaMusic/types';

const track = (id: number) => ({_: 'plumaMusicTrack', pFlags: {}, id, title: '' + id, performer: 'p', duration: 1}) as Track;
const album = (id: number) => ({_: 'plumaMusicAlbum', id, title: '' + id, performer: 'p', tracks_count: 1, duration: 1}) as Album;
const artist = (id: number) => ({_: 'plumaMusicArtist', id, name: '' + id}) as Artist;
const section = (kind: string, items: Partial<Section>) => ({_: 'plumaMusicSection', kind, ...items}) as Section;

test('the sections of a listener', () => {
  const home = readHome([
    section('mix_deeper', {tracks: [track(1)]}),
    section('mix_new', {tracks: [track(2)]}),
    section('recent', {albums: [album(10), album(11)], tracks: [track(3)]}),
    section('mix_genre_rock', {tracks: [track(4)]}),
    section('mix_genre_unheard_of', {tracks: [track(5)]}),
    section('stations', {artists: [artist(20)]}),
    section('new_albums', {albums: [album(12), album(10)]}),
    section('artists', {artists: [artist(21)]}),
    section('chart_cis', {tracks: [track(6)]}),
    section('chart_mars', {tracks: [track(7)]}),
    section('chart_world', {tracks: [track(8)]})
  ]);

  expect(home.genres.map(({title}) => title)).toEqual(['Pluma.Music.Home.MixGenreRock']);
  expect(home.charts.map(({name}) => name)).toEqual(['cis', 'world']);
  expect(home.recent.tracks).toHaveLength(1);
  expect(home.stations).toHaveLength(1);
  // a mix, a release and something heard in turn; an album is there once
  expect(home.picks.map((pick) => pick.type === 'mix' ? pick.mix.kind : pick.album.id))
  .toEqual(['mix_deeper', 12, 11, 'mix_new', 10]);
  expect(isHomeEmpty(home)).toBe(false);
});

test('a newcomer sees the charts, and nothing before they are made', () => {
  const home = readHome([section('chart_cis', {tracks: [track(1)]})]);
  expect(home.picks).toHaveLength(0);
  expect(isHomeEmpty(home)).toBe(false);
  expect(isHomeEmpty(readHome([]))).toBe(true);
});

test('a chart in columns', () => {
  expect(inColumns([1, 2, 3, 4, 5], 4)).toEqual([[1, 2, 3, 4], [5]]);
});

test('neighbours never share a colour', () => {
  for(const row of Object.keys(ROW_STARTS) as (keyof typeof ROW_STARTS)[]) {
    for(let place = 0; place < 20; ++place) {
      expect(getColorsAt(row, place)).not.toBe(getColorsAt(row, place + 1));
      expect(getColorsAt(row, place)).not.toBe(getColorsAt(row, place + 2));
    }
  }

  expect(FAMILIES).toContain(getColorsOf(123));
  expect(getColorsOf('123')).toBe(getColorsOf(123));
});

test('the section is shown by the key of the app config and the capability together', () => {
  expect(isMusicShown({pluma_music: true}, 1)).toBe(true);
  expect(isMusicShown({pluma_music: true}, 0)).toBe(false);
  expect(isMusicShown({pluma_music: false}, 1)).toBe(false);
  expect(isMusicShown({}, 1)).toBe(false);
  expect(isMusicShown(undefined, 1)).toBe(false);
});

test('the latest release is of the last year, the first named of several', () => {
  const albums = [{id: 1, year: 2019}, {id: 2, year: 2024}, {id: 3, year: 2024}, {id: 4}] as Album[];
  expect(getLatest(albums).id).toBe(2);
  expect(getLatest([{id: 4}] as Album[])).toBeUndefined();
});
