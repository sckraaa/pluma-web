import type {LyricsLine} from '@components/plumaMusic/lyrics';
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

/** What a person listens to; `left` is how many seconds that is known for */
export type Listening = {userId: UserId, track?: Track, left: number};

export type PlaybackState = 'playing' | 'paused' | 'stopped';

export type PlaybackReport = {
  /** The tab that plays: the tabs of one browser are one device to the server */
  player: string,
  id: MusicId,
  position: number,
  state: PlaybackState
};

export type DownloadError = 'space' | 'limit' | 'gone' | 'failed';
export type DownloadStatus = {state: 'waiting' | 'loading' | 'done' | 'failed', progress?: number, error?: DownloadError};
/** The new status of a track; nothing once it is not kept */
export type DownloadChange = {id: MusicId, status?: DownloadStatus};
/** A list kept as a whole */
export type DownloadedPart = {kind: 'album', item: Album} | {kind: 'playlist', item: Playlist} | {kind: 'liked', item: {id: 'all'}};
/** How far a kept list is; `isStopped`: the user has stopped it, and what is here stays */
export type DownloadedListState = {total: number, done: number, waiting: number, size: number, isStopped: boolean};

/** The words of a track; with times, each line has its own */
export type Lyrics = {synced: boolean, lines: LyricsLine[]};
