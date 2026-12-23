import {scaffoldSolidJSTab, scaffoldSolidJSTabEventable} from '@components/solidJsTabs/scaffoldSolidJSTab';
import type {Chart, Mix} from '@components/plumaMusic/homeModel';
import type {Colors} from '@components/plumaMusic/palette';
import type {Album, Artist, MusicFilter, Playlist, Track} from '@components/plumaMusic/types';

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

export type ArtistPartPayload = {artist: ArtistStub, tracks?: Track[], albums?: Album[]};

/** All of the popular tracks of an artist, or of the albums */
export const AppPlumaMusicArtistPartTab = scaffoldSolidJSTab<ArtistPartPayload>({
  title: ({tracks}) => tracks ? 'Pluma.Music.Popular' : 'Pluma.Music.Albums',
  getComponentModule: () => import('@components/plumaMusic/artist').then(({ArtistPart}) => ({default: ArtistPart}))
});

/** One list of the library, or the listening history */
export const AppPlumaMusicLibraryTab = scaffoldSolidJSTab<LibraryPart>({
  title: (part) => LIBRARY_TITLES[part],
  getComponentModule: () => import('@components/plumaMusic/libraryList')
});

/** The music kept in this browser */
export const AppPlumaMusicDownloadsTab = scaffoldSolidJSTab({
  title: 'Pluma.Music.DownloadedMusic',
  getComponentModule: () => import('@components/plumaMusic/downloadsView')
});

/** Moving playlists and liked tracks here from another service */
export const AppPlumaMusicTransferTab = scaffoldSolidJSTab({
  title: 'Pluma.Music.Transfer',
  getComponentModule: () => import('@components/plumaMusic/transfer')
});

/** Who sees what the user listens to */
export const AppPlumaMusicPrivacyTab = scaffoldSolidJSTabEventable({
  title: 'Pluma.Music.ListeningPrivacy',
  getComponentModule: () => import('@components/plumaMusic/listeningPrivacy')
});

export const LIBRARY_TITLES = {
  playlists: 'Pluma.Music.Playlists',
  artists: 'Pluma.Music.Artists',
  albums: 'Pluma.Music.Albums',
  tracks: 'Pluma.Music.Liked',
  history: 'Pluma.Music.Home.Recent'
} as const;
