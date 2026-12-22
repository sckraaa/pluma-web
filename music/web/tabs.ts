import {scaffoldSolidJSTab} from '@components/solidJsTabs/scaffoldSolidJSTab';
import type {Chart, Mix} from '@components/plumaMusic/homeModel';
import type {Colors} from '@components/plumaMusic/palette';
import type {Album, Artist, MusicFilter, Playlist} from '@components/plumaMusic/types';

/** An album or an artist as the place that leads to it knows it: a track names them by id alone */
export type AlbumStub = Pick<Album, 'id' | 'title'> & Partial<Album>;
export type ArtistStub = Pick<Artist, 'id' | 'name'> & Partial<Artist>;

export type Collection =
  {type: 'album', album: AlbumStub} |
  {type: 'playlist', playlist: Playlist} |
  {type: 'mix', mix: Mix, colors: Colors} |
  {type: 'chart', chart: Chart, colors: Colors};

export type LibraryPart = Exclude<MusicFilter, 'all'> | 'history';

/** The section: home, the library and the search, in one tab */
export const AppPlumaMusicTab = scaffoldSolidJSTab({
  title: 'Pluma.Music.Title',
  getComponentModule: () => import('@components/plumaMusic/root')
});

/** An album, a playlist, a mix or a chart */
export const AppPlumaMusicCollectionTab = scaffoldSolidJSTab<Collection>({
  title: ({type}) => {
    switch(type) {
      case 'album': return 'Pluma.Music.Album';
      case 'playlist': return 'Pluma.Music.Playlist';
      default: return 'Pluma.Music.Title';
    }
  },
  getComponentModule: () => import('@components/plumaMusic/collection')
});

export const AppPlumaMusicArtistTab = scaffoldSolidJSTab<ArtistStub>({
  title: 'Pluma.Music.Artist',
  getComponentModule: () => import('@components/plumaMusic/artist')
});

/** One list of the library, or the listening history */
export const AppPlumaMusicLibraryTab = scaffoldSolidJSTab<LibraryPart>({
  title: (part) => LIBRARY_TITLES[part],
  getComponentModule: () => import('@components/plumaMusic/libraryList')
});

export const LIBRARY_TITLES = {
  playlists: 'Pluma.Music.Playlists',
  artists: 'Pluma.Music.Artists',
  albums: 'Pluma.Music.Albums',
  tracks: 'Pluma.Music.Tracks',
  history: 'Pluma.Music.History'
} as const;
