import type {PlumaMusicAlbum, PlumaMusicArtist, PlumaMusicPlaylist, PlumaMusicSection, PlumaMusicTrack} from '@layer';

export type Track = PlumaMusicTrack.plumaMusicTrack;
export type Album = PlumaMusicAlbum.plumaMusicAlbum;
export type Artist = PlumaMusicArtist.plumaMusicArtist;
export type Playlist = PlumaMusicPlaylist.plumaMusicPlaylist;
export type Section = PlumaMusicSection.plumaMusicSection;
export type MusicId = Track['id'];

export type ChartName = 'cis' | 'world' | 'pluma';
export type MusicFilter = 'all' | 'tracks' | 'albums' | 'artists' | 'playlists';

export type MusicItems = {
  count: number,
  tracks: Track[],
  albums: Album[],
  artists: Artist[],
  playlists: Playlist[],
  nextOffset?: string
};

export type LibraryIds = {tracks: MusicId[], albums: MusicId[], artists: MusicId[]};

/** What can be saved to the library */
export type SavedItem =
  {kind: 'track', item: Track} |
  {kind: 'album', item: Album} |
  {kind: 'artist', item: Artist} |
  {kind: 'playlist', item: Playlist};

export type PlaybackState = 'playing' | 'paused' | 'stopped';

export type PlaybackReport = {
  /** The tab that plays: the tabs of one browser are one device to the server */
  player: string,
  id: MusicId,
  position: number,
  state: PlaybackState
};
