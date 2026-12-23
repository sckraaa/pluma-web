import type {
  Document,
  InputFile,
  InputPlumaMusicItem,
  InputPlumaMusicPlaylist,
  PlumaMusicChart,
  PlumaMusicFilter,
  PlumaMusicItems,
  PlumaMusicTransfer,
  PlumaUserListening
} from '@layer';
import {AppManager} from '@appManagers/manager';
import pause from '@helpers/schedulers/pause';
import CacheStorageController from '@lib/files/cacheStorage';
import getDownloadMediaDetails from '@appManagers/utils/download/getDownloadMediaDetails';
import {MusicDownloads} from '@components/plumaMusic/downloads';
import {getErrorType} from '@components/plumaMusic/errors';
import {getMusicItem, MusicMedia} from '@components/plumaMusic/media';
import type {
  Album,
  Artist,
  ChartName,
  DownloadedPart,
  LibraryIds,
  Listening,
  Lyrics,
  MusicFilter,
  MusicId,
  MusicItems,
  PlaybackReport,
  Playlist,
  SavedItem,
  Section,
  Track
} from '@components/plumaMusic/types';

const FILTERS: Record<MusicFilter, PlumaMusicFilter['_']> = {
  all: 'plumaMusicFilterAll',
  tracks: 'plumaMusicFilterTracks',
  albums: 'plumaMusicFilterAlbums',
  artists: 'plumaMusicFilterArtists',
  playlists: 'plumaMusicFilterPlaylists'
};

const CHARTS: Record<ChartName, PlumaMusicChart['_']> = {
  cis: 'plumaMusicChartCis',
  world: 'plumaMusicChartWorld',
  pluma: 'plumaMusicChartPluma'
};

const PLAYBACK_STATES = {
  playing: 'plumaMusicPlaybackPlaying',
  paused: 'plumaMusicPlaybackPaused',
  stopped: 'plumaMusicPlaybackStopped'
} as const;

/** The first pages the server answers "not modified" for, by what was asked */
const KEPT_PAGES = 40;

export type PlaylistPage = {playlist: Playlist, count: number, tracks: Track[]};

/**
 * The methods of the Music section (plumaMusic.*, ADR 0077 of the server repository), in the worker
 * with the other managers. It saves the pictures and the documents they bring, keeps the answers
 * the server can say "not modified" of, and tells the tabs when the library changes, here or on
 * another device (pluma_music_library).
 */
export default class AppPlumaMusicManager extends AppManager {
  private home: {hash: string | number, sections: Section[]};
  private pages = new Map<string, {hash: string | number, value: MusicItems | PlaylistPage}>();
  private libraryIds: {hash: string | number} & LibraryIds;

  private downloads: MusicDownloads;

  private lastPlayer: string;
  private report: PlaybackReport;
  private reporting: Promise<void>;

  protected after() {
    this.apiUpdatesManager.addMultipleEventsListeners({
      updatePlumaMusicLibrary: () => this.onLibraryChange(),
      updatePlumaUserListening: ({listening}) => {
        this.rootScope.dispatchEvent('pluma_music_listening', this.toListening(listening));
      }
    });
  }

  /** The server moves tracks here by itself and tells of it only when asked (getTransfers) */
  public libraryChanged() {
    this.onLibraryChange();
  }

  private onLibraryChange() {
    this.rootScope.dispatchEvent('pluma_music_library', undefined);
  }

  /** The end of it by the server's clock is told as seconds from now, whatever the clock here says */
  private toListening({user_id, track, expires}: PlumaUserListening): Listening {
    return {
      userId: user_id,
      track: track && this.saveTracks([track])[0],
      left: expires - this.timeManager.getServerTime()
    };
  }

  /** What the people listen to now; one who does not, or hides it, has no track */
  public async getListening(userIds: UserId[]) {
    const found = await this.apiManager.invokeApi('plumaMusic.getListening', {
      id: userIds.map((userId) => this.appUsersManager.getUserInput(userId))
    });
    return found.map((listening) => this.toListening(listening));
  }

  // * the covers: photos of the server, which have no reference to go stale
  private saveCover(item: Track | Album | Playlist) {
    if(item.cover) item.cover = this.appPhotosManager.savePhoto(item.cover);
  }

  private saveTracks(tracks: Track[]) {
    tracks.forEach((track) => this.saveCover(track));
    return tracks;
  }

  private saveAlbums(albums: Album[]) {
    albums.forEach((album) => this.saveCover(album));
    return albums;
  }

  private saveArtists(artists: Artist[]) {
    artists.forEach((artist) => {
      if(artist.photo) artist.photo = this.appPhotosManager.savePhoto(artist.photo);
    });
    return artists;
  }

  private savePlaylists(playlists: Playlist[]) {
    playlists.forEach((playlist) => this.saveCover(playlist));
    return playlists;
  }

  private saveItems(items: PlumaMusicItems.plumaMusicItems): MusicItems {
    return {
      count: items.count,
      tracks: this.saveTracks(items.tracks),
      albums: this.saveAlbums(items.albums),
      artists: this.saveArtists(items.artists),
      playlists: this.savePlaylists(items.playlists),
      nextOffset: items.next_offset
    };
  }

  private keepPage(key: string, hash: string | number, value: MusicItems | PlaylistPage) {
    this.pages.delete(key);
    this.pages.set(key, {hash, value});
    if(this.pages.size > KEPT_PAGES) {
      this.pages.delete(this.pages.keys().next().value);
    }
  }

  /** A page of a list the server has a hash of: the kept one when it did not change */
  private async getHashedItems(key: string, request: (hash: string | number) => Promise<PlumaMusicItems>): Promise<MusicItems> {
    const kept = this.pages.get(key);
    const result = await request(kept?.hash ?? 0);
    if(result._ === 'plumaMusic.itemsNotModified') {
      // * asked by 0 the server always answers in full
      return kept.value as MusicItems;
    }

    const value = this.saveItems(result);
    this.keepPage(key, result.hash, value);
    return value;
  }

  /** The picture of the section's media in a message, saved as those of its lists are */
  public saveMessageMedia(media: MusicMedia) {
    this.saveCover(getMusicItem(media).item);
  }

  public async getHome(): Promise<Section[]> {
    const kept = this.home;
    const result = await this.apiManager.invokeApi('plumaMusic.getHome', {hash: kept?.hash ?? 0});
    if(result._ === 'plumaMusic.homeNotModified') {
      return kept.sections;
    }

    for(const section of result.sections) {
      this.saveTracks(section.tracks ?? []);
      this.saveAlbums(section.albums ?? []);
      this.saveArtists(section.artists ?? []);
      this.savePlaylists(section.playlists ?? []);
    }

    this.home = {hash: result.hash, sections: result.sections};
    return result.sections;
  }

  /** The home screen as it was last seen, to draw while the server is asked */
  public getKeptHome(): Section[] {
    return this.home?.sections;
  }

  public getChart(name: ChartName, offset = '', limit = 100) {
    return this.getHashedItems(`chart_${name}_${offset}_${limit}`, (hash) => this.apiManager.invokeApi('plumaMusic.getChart', {
      chart: {_: CHARTS[name]},
      offset,
      limit,
      hash
    }));
  }

  public async getRadio(seed: MusicId, limit = 30) {
    const items = await this.apiManager.invokeApi('plumaMusic.getRadio', {track_id: seed, limit});
    return items._ === 'plumaMusic.items' ? this.saveTracks(items.tracks) : [];
  }

  public async search(q: string, filter: MusicFilter, offset = '', limit = 30) {
    const items = await this.apiManager.invokeApi('plumaMusic.search', {q, filter: {_: FILTERS[filter]}, offset, limit});
    if(items._ !== 'plumaMusic.items') {
      throw new Error('plumaMusic.search: not modified, with no hash sent');
    }

    return this.saveItems(items);
  }

  /** The words of a track; with times, each line has its own */
  public getLyrics(id: MusicId) {
    return this.kept.getLyrics(id);
  }

  private async requestLyrics(id: MusicId): Promise<Lyrics> {
    const {pFlags, lines} = await this.apiManager.invokeApi('plumaMusic.getLyrics', {track_id: id});
    const synced = !!pFlags.synced && lines.every(({time_ms}) => time_ms !== undefined);
    return {synced, lines: lines.map(({time_ms, text}) => ({time: time_ms && time_ms / 1000, text}))};
  }

  public getSuggestions(q: string) {
    return this.apiManager.invokeApi('plumaMusic.getSuggestions', {q});
  }

  /** What the search offers while it is typed: things of the catalog, with their covers */
  public async getHints(q: string) {
    const items = await this.apiManager.invokeApi('plumaMusic.getHints', {q});
    if(items._ !== 'plumaMusic.items') {
      throw new Error('plumaMusic.getHints: not modified, with no hash sent');
    }

    return this.saveItems(items);
  }

  public async getAlbum(id: MusicId) {
    const {album, tracks} = await this.apiManager.invokeApi('plumaMusic.getAlbum', {id});
    return {album: this.saveAlbums([album])[0], tracks: this.saveTracks(tracks)};
  }

  public async getArtist(id: MusicId) {
    const {artist, top_tracks, albums} = await this.apiManager.invokeApi('plumaMusic.getArtist', {id});
    return {
      artist: this.saveArtists([artist])[0],
      topTracks: this.saveTracks(top_tracks),
      albums: this.saveAlbums(albums)
    };
  }

  public getLibrary(filter: MusicFilter, offset = '', limit = 50) {
    return this.getHashedItems(`library_${filter}_${offset}_${limit}`, (hash) => this.apiManager.invokeApi('plumaMusic.getLibrary', {
      filter: {_: FILTERS[filter]},
      offset,
      limit,
      hash
    }));
  }

  public async getLibraryIds(): Promise<LibraryIds> {
    const result = await this.apiManager.invokeApi('plumaMusic.getLibraryIds', {hash: this.libraryIds?.hash ?? 0});
    if(result._ === 'plumaMusic.libraryIds') {
      this.libraryIds = result;
    }

    const {tracks, albums, artists} = this.libraryIds;
    return {tracks, albums, artists};
  }

  private getInputPlaylist({id, access_hash}: Playlist): InputPlumaMusicPlaylist {
    return {_: 'inputPlumaMusicPlaylist', id, access_hash};
  }

  private getInputItem({kind, item}: SavedItem): InputPlumaMusicItem {
    switch(kind) {
      case 'track':
        return {_: 'inputPlumaMusicTrack', id: item.id};
      case 'album':
        return {_: 'inputPlumaMusicAlbum', id: item.id};
      case 'artist':
        return {_: 'inputPlumaMusicArtist', id: item.id};
      case 'playlist':
        return {_: 'inputPlumaMusicItemPlaylist', playlist: this.getInputPlaylist(item)};
    }
  }

  // * the server tells the user's other devices of a change; the tabs of this one are told here
  public async saveToLibrary(item: SavedItem, unsave?: boolean) {
    await this.apiManager.invokeApi('plumaMusic.saveToLibrary', {
      unsave: unsave || undefined,
      item: this.getInputItem(item)
    });
    this.onLibraryChange();
  }

  public async createPlaylist(title: string, about?: string, tracks: MusicId[] = []) {
    const playlist = await this.apiManager.invokeApi('plumaMusic.createPlaylist', {title, about: about || undefined, tracks});
    this.onLibraryChange();
    return this.savePlaylists([playlist])[0];
  }

  public async editPlaylist(playlist: Playlist, change: {
    title?: string,
    about?: string,
    add?: MusicId[],
    remove?: MusicId[],
    order?: MusicId[]
  }) {
    const edited = await this.apiManager.invokeApi('plumaMusic.editPlaylist', {
      playlist: this.getInputPlaylist(playlist),
      ...change
    });
    this.onLibraryChange();
    return this.savePlaylists([edited])[0];
  }

  /** The user's own cover of a playlist; without a file the drawn one is back */
  public async setPlaylistCover(playlist: Playlist, file?: InputFile) {
    const edited = await this.apiManager.invokeApi('plumaMusic.setPlaylistCover', {
      playlist: this.getInputPlaylist(playlist),
      file
    });
    this.onLibraryChange();
    return this.savePlaylists([edited])[0];
  }

  public async deletePlaylist(playlist: Playlist) {
    await this.apiManager.invokeApi('plumaMusic.deletePlaylist', {playlist: this.getInputPlaylist(playlist)});
    this.onLibraryChange();
  }

  public async getPlaylist(input: Playlist, offset = 0, limit = 100): Promise<PlaylistPage> {
    const key = `playlist_${input.id}_${offset}_${limit}`;
    const kept = this.pages.get(key);
    const result = await this.apiManager.invokeApi('plumaMusic.getPlaylist', {
      playlist: this.getInputPlaylist(input),
      offset,
      limit,
      hash: kept?.hash ?? 0
    });
    if(result._ === 'plumaMusic.playlistFullNotModified') {
      return kept.value as PlaylistPage;
    }

    this.appUsersManager.saveApiUsers(result.users);
    const value: PlaylistPage = {
      playlist: this.savePlaylists([result.playlist])[0],
      count: result.count,
      tracks: this.saveTracks(result.tracks)
    };
    this.keepPage(key, result.hash, value);
    return value;
  }

  public async getHistory(offset = '', limit = 50) {
    const items = await this.apiManager.invokeApi('plumaMusic.getHistory', {offset, limit});
    if(items._ !== 'plumaMusic.items') {
      throw new Error('plumaMusic.getHistory: not modified, with no hash sent');
    }

    return this.saveItems(items);
  }

  public async clearHistory() {
    await this.apiManager.invokeApi('plumaMusic.clearHistory', {});
    this.onLibraryChange();
  }

  // * where the user stopped, for the next start of any of their devices
  public async getSavedPlayer() {
    const {index, position, date, queue} = await this.apiManager.invokeApi('plumaMusic.getPlayer', {});
    return {index, position, date, queue: this.saveTracks(queue)};
  }

  public savePlayer(queue: MusicId[], index: number, position: number) {
    return this.apiManager.invokeApi('plumaMusic.savePlayer', {queue, index, position: Math.max(0, Math.floor(position))});
  }

  // * the lists moved here from other services; the server does it, with no tab open too
  private saveTransfers(transfers: PlumaMusicTransfer[]) {
    transfers.forEach(({playlist}) => playlist && this.saveCover(playlist));
    return transfers;
  }

  public async startTransfer(from: {link: string} | {file: InputFile}) {
    const transfers = await this.apiManager.invokeApi('plumaMusic.startTransfer', from);
    this.onLibraryChange();
    return this.saveTransfers(transfers);
  }

  public async getTransfers() {
    return this.saveTransfers(await this.apiManager.invokeApi('plumaMusic.getTransfers', {}));
  }

  public getTransferMissing(id: PlumaMusicTransfer['id']) {
    return this.apiManager.invokeApi('plumaMusic.getTransferMissing', {id});
  }

  public deleteTransfer(id: PlumaMusicTransfer['id']) {
    return this.apiManager.invokeApi('plumaMusic.deleteTransfer', {id});
  }

  // * the sign-in to another service, which gives the server the whole library once
  public getSignInServices() {
    return this.apiManager.invokeApi('plumaMusic.getSignInServices', {});
  }

  public startSignIn(service: string) {
    return this.apiManager.invokeApi('plumaMusic.startSignIn', {service});
  }

  public finishSignIn(id: string, ticket: string) {
    return this.apiManager.invokeApi('plumaMusic.finishSignIn', {id, ticket});
  }

  public getSignIn(id: string) {
    return this.apiManager.invokeApi('plumaMusic.getSignIn', {id});
  }

  /**
   * The document of a track to play. Its reference is of a few hours and of this user; the context
   * lets the references storage ask for the track anew when the server says it has expired.
   */
  public async getTrackFile(id: MusicId) {
    const {track, document} = await this.apiManager.invokeApi('plumaMusic.getTrackFile', {
      id,
      quality: {_: 'plumaMusicQualityHigh'}
    });
    return {
      track: this.saveTracks([track])[0],
      doc: this.appDocsManager.saveDoc(document as Document.document, {type: 'plumaTrack', trackId: id})
    };
  }

  /** The clip of a track, a video of the server's like any other */
  public async getTrackClip(id: MusicId) {
    const document = await this.apiManager.invokeApi('plumaMusic.getTrackClip', {id});
    return this.appDocsManager.saveDoc(document as Document.document, {type: 'plumaTrack', trackId: id, isClip: true});
  }

  // --- The music kept in this browser (downloads.ts) ---

  private get kept() {
    return this.downloads ??= new MusicDownloads({
      userId: () => this.appUsersManager.getSelf().id,
      storage: new CacheStorageController('plumaMusic'),
      getTrackFile: (id) => this.getTrackFile(id),
      getLyrics: (id) => this.requestLyrics(id),
      download: (doc) => this.apiFileManager.downloadMedia({media: doc}),
      uncache: (doc) => {
        const {fileName} = getDownloadMediaDetails({media: doc});
        this.apiFileManager.delete(fileName).catch((err) => this.log.error('the cached copy stays', err));
      },
      onChange: (changes) => this.rootScope.dispatchEvent('pluma_music_downloads', changes),
      log: this.log.error
    });
  }

  public getDownloadStatuses() {
    return this.kept.getStatuses();
  }

  public getDownloads() {
    return this.kept.getAll();
  }

  public setDownloadsLimit(limit: number) {
    return this.kept.setLimit(limit);
  }

  public getDownload(id: MusicId) {
    return this.kept.get(id);
  }

  public addDownloads(tracks: Track[], list?: DownloadedPart) {
    return this.kept.add(tracks, list);
  }

  public removeDownloads(ids: MusicId[]) {
    return this.kept.remove(ids);
  }

  public getDownloadedListState(list: DownloadedPart) {
    return this.kept.getListState(list);
  }

  public stopDownloadedList(list: DownloadedPart) {
    return this.kept.stopList(list);
  }

  public removeDownloadedList(list: DownloadedPart) {
    return this.kept.removeList(list);
  }

  public removeAllDownloads() {
    return this.kept.removeAll();
  }

  /**
   * What the player does, for the listening history and for those who see what the user listens to.
   * The server knows one device behind all the tabs of a browser, so a pause of a tab that is not
   * the one playing is not told. The reports go one at a time, and of those that wait only the last.
   */
  public reportPlayback(report: PlaybackReport) {
    if(report.state === 'playing') {
      this.lastPlayer = report.player;
    } else if(this.lastPlayer !== report.player) {
      return;
    }

    this.report = report;
    this.reporting ??= this.sendReports().finally(() => {
      this.reporting = undefined;
    });
  }

  private async sendReports() {
    while(this.report) {
      const report = this.report;
      this.report = undefined;
      try {
        await this.apiManager.invokeApi('plumaMusic.reportPlayback', {
          id: report.id,
          position: Math.max(0, Math.floor(report.position)),
          state: {_: PLAYBACK_STATES[report.state]}
        }, {floodMaxTimeout: 0, noRetry: true});
      } catch(err) {
        const wait = +(getErrorType(err).match(/^FLOOD_WAIT_(\d+)/)?.[1] ?? 0);
        if(!wait) {
          // * the next one, a minute later at most, makes up for it
          this.log.error('reportPlayback', err);
          continue;
        }

        await pause(wait * 1000);
        this.report ??= report;
      }
    }
  }
}
