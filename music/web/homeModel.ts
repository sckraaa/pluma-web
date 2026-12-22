/*
 * What the sections of plumaMusic.getHome are on the screen. The kinds are the server's
 * (app/service/music/internal/home/sections.go); one this build does not know it leaves out.
 */

import type {LangPackKey} from '@lib/langPack';
import type {Album, ChartName, Section, Track} from '@components/plumaMusic/types';

const MIXES: {[kind: string]: LangPackKey} = {
  mix_deeper: 'Pluma.Music.Home.MixDeeper',
  mix_recall: 'Pluma.Music.Home.MixRecall',
  mix_new: 'Pluma.Music.Home.MixNew'
};

const MIX_TEXTS: {[kind: string]: LangPackKey} = {
  mix_deeper: 'Pluma.Music.Home.MixDeeperText',
  mix_recall: 'Pluma.Music.Home.MixRecallText',
  mix_new: 'Pluma.Music.Home.MixNewText'
};

const GENRE_MIXES: {[kind: string]: LangPackKey} = {
  mix_genre_alternative: 'Pluma.Music.Home.MixGenreAlternative',
  mix_genre_blues: 'Pluma.Music.Home.MixGenreBlues',
  mix_genre_classical: 'Pluma.Music.Home.MixGenreClassical',
  mix_genre_country: 'Pluma.Music.Home.MixGenreCountry',
  mix_genre_electronic: 'Pluma.Music.Home.MixGenreElectronic',
  mix_genre_folk: 'Pluma.Music.Home.MixGenreFolk',
  mix_genre_hiphop: 'Pluma.Music.Home.MixGenreHiphop',
  mix_genre_jazz: 'Pluma.Music.Home.MixGenreJazz',
  mix_genre_latin: 'Pluma.Music.Home.MixGenreLatin',
  mix_genre_metal: 'Pluma.Music.Home.MixGenreMetal',
  mix_genre_pop: 'Pluma.Music.Home.MixGenrePop',
  mix_genre_reggae: 'Pluma.Music.Home.MixGenreReggae',
  mix_genre_rock: 'Pluma.Music.Home.MixGenreRock',
  mix_genre_soul: 'Pluma.Music.Home.MixGenreSoul'
};

export const CHART_KEYS: Record<ChartName, LangPackKey> = {
  cis: 'Pluma.Music.Home.ChartCis',
  world: 'Pluma.Music.Home.ChartWorld',
  pluma: 'Pluma.Music.Home.ChartPluma'
};

export type Mix = {kind: string, title: LangPackKey, text?: LangPackKey, tracks: Track[]};
export type Chart = {name: ChartName, title: LangPackKey, tracks: Track[]};
export type Pick =
  {type: 'mix', caption: LangPackKey, mix: Mix} |
  {type: 'album', caption: LangPackKey, album: Album};

export type HomeScreen = {
  picks: Pick[],
  recent: {albums: Album[], tracks: Track[]},
  genres: Mix[],
  stations: Section['artists'],
  newAlbums: Album[],
  artists: Section['artists'],
  charts: Chart[]
};

const PICKED_ALBUMS = 3;

/**
 * The top picks are made here of the mixes, the new albums and what was listened to last, a mix
 * and two albums in turn (ADR 0077, task 138).
 */
function pickTop(mixes: Mix[], newAlbums: Album[], recent: Album[]): Pick[] {
  const releases = newAlbums.slice(0, PICKED_ALBUMS);
  const again = recent.filter((album) => !releases.some(({id}) => id === album.id)).slice(0, PICKED_ALBUMS);
  const picks: Pick[] = [];
  for(let i = 0; i < Math.max(mixes.length, releases.length, again.length); ++i) {
    if(mixes[i]) picks.push({type: 'mix', caption: 'Pluma.Music.Home.MadeForYou', mix: mixes[i]});
    if(releases[i]) picks.push({type: 'album', caption: 'Pluma.Music.NewRelease', album: releases[i]});
    if(again[i]) picks.push({type: 'album', caption: 'Pluma.Music.ListenAgain', album: again[i]});
  }

  return picks;
}

export function readHome(sections: Section[]): HomeScreen {
  const mixes: Mix[] = [], genres: Mix[] = [], charts: Chart[] = [];
  const screen: HomeScreen = {picks: [], recent: {albums: [], tracks: []}, genres, stations: [], newAlbums: [], artists: [], charts};
  for(const {kind, tracks = [], albums = [], artists = []} of sections) {
    if(MIXES[kind]) {
      tracks.length && mixes.push({kind, title: MIXES[kind], text: MIX_TEXTS[kind], tracks});
    } else if(GENRE_MIXES[kind]) {
      tracks.length && genres.push({kind, title: GENRE_MIXES[kind], tracks});
    } else if(kind === 'recent') {
      screen.recent = {albums, tracks};
    } else if(kind === 'stations') {
      screen.stations = artists;
    } else if(kind === 'new_albums') {
      screen.newAlbums = albums;
    } else if(kind === 'artists') {
      screen.artists = artists;
    } else if(kind.startsWith('chart_')) {
      const name = kind.slice('chart_'.length) as ChartName;
      CHART_KEYS[name] && tracks.length && charts.push({name, title: CHART_KEYS[name], tracks});
    }
  }

  screen.picks = pickTop(mixes, screen.newAlbums, screen.recent.albums);
  return screen;
}

export function isHomeEmpty(home: HomeScreen) {
  return !home.picks.length && !home.recent.tracks.length && !home.recent.albums.length && !home.genres.length &&
    !home.stations.length && !home.newAlbums.length && !home.artists.length && !home.charts.length;
}

/** A list in columns of `size`: the chart on the home screen */
export function inColumns<T>(items: T[], size: number): T[][] {
  const columns: T[][] = [];
  for(let i = 0; i < items.length; i += size) columns.push(items.slice(i, i + size));
  return columns;
}

/** The release of the last year; of several, the one the server names first */
export function getLatest(albums: Album[]): Album | undefined {
  return albums.reduce<Album | undefined>((latest, album) => {
    return album.year && (!latest || album.year > latest.year) ? album : latest;
  }, undefined);
}
