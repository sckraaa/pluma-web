/*
 * The music kept in this browser (task 153 of the server repository, ADR 0077 section 10): the files
 * and their index in a Cache Storage of their own, which the cleaner of the cache does not touch
 * (its names are listed in constants.ts) and logging out clears. The index is by the track and not by
 * the document: the server may drop its copy and make another, and the file here plays all the same.
 * Lives in the worker, so that a tab may close while an album is being fetched.
 */

import type {MyDocument} from '@appManagers/appDocsManager';
import pause from '@helpers/schedulers/pause';
import CacheStorageController from '@lib/files/cacheStorage';
import type {CancellablePromise} from '@helpers/cancellablePromise';
import {getErrorType, toMusicError} from '@components/plumaMusic/errors';
import type {Album, DownloadChange, DownloadedPart, DownloadError, DownloadStatus, MusicId, Playlist, Track} from '@components/plumaMusic/types';

/** The server's own load is the limit, not a quota: a list goes a track or two at a time */
const AT_ONCE = 2;
const PREPARING_PAUSE = 2000;
const PREPARING_LIMIT = 5 * 60e3;
/** What was asked for as a single track and not with a list */
const ALONE = 'track';

type Entry = {
  track: Track,
  /** Its document and size, once the file is here */
  doc?: MyDocument,
  size?: number,
  date: number,
  /** Did not fit the limit: it waits to be asked for again, after a restart too */
  isOver?: boolean,
  /** The lists it is kept for: it goes with the last of them */
  parts: string[]
};

type Index = {
  entries: Record<string, Entry>,
  lists: Record<string, {kind: 'album', item: Album} | {kind: 'playlist', item: Playlist}>,
  /** How much may be kept, in bytes; nothing for as much as there is room for */
  limit?: number
};

export type DownloadsDeps = {
  userId: () => string | number,
  storage: Pick<CacheStorageController, 'getFile' | 'saveFile' | 'delete'>,
  getTrackFile: (id: MusicId) => Promise<{track: Track, doc: MyDocument}>,
  download: (doc: MyDocument) => CancellablePromise<Blob>,
  /** Takes the file out of the cache it was downloaded through */
  uncache: (doc: MyDocument) => void,
  onChange: (changes: DownloadChange[]) => void,
  log: (...args: any[]) => void
};

export const getFileName = (userId: string | number, id: MusicId) => `${userId}_${id}`;
const getIndexName = (userId: string | number) => `${userId}_index`;
const keyOfList = (kind: 'album' | 'playlist', id: MusicId) => `${kind}_${id}`;

export function toDownloadError(err: unknown): DownloadError {
  const {name} = (err ?? {}) as Error;
  if(name === 'QuotaExceededError') return 'space';
  const error = toMusicError(err);
  return error === 'gone' ? 'gone' : 'failed';
}

export class MusicDownloads {
  private index: Index;
  private loading: Promise<Index>;
  private saving: Promise<void> = Promise.resolve();
  /** What is waiting, fetched now or has failed; what is here is in the index */
  private statuses = new Map<string, DownloadStatus>();
  private queue: string[] = [];
  /** What is on its way: asked for again after a refusal, it is what is already coming */
  private fetching = new Set<string>();
  /** How much of the limit is taken by the files being fetched */
  private coming = new Map<string, number>();

  constructor(private deps: DownloadsDeps) {}

  private load() {
    return this.loading ??= this.deps.storage.getFile(getIndexName(this.deps.userId()), 'json').catch((err: ApiError) => {
      if(err?.type === 'NO_ENTRY_FOUND') return;
      // * not an empty one: written over it, everything kept would be lost; the next call reads it again
      this.deps.log('the index of the downloads did not open', err);
      this.loading = undefined;
      throw err;
    }).then((index?: Index) => {
      this.index = index ?? {entries: {}, lists: {}};
      // * what the last session did not finish goes on
      Object.entries(this.index.entries).forEach(([key, {doc, isOver}]) => {
        if(isOver) this.statuses.set(key, {state: 'failed', error: 'limit'});
        else if(!doc) this.enqueue(key);
      });
      this.run();
      return this.index;
    });
  }

  private save() {
    // * one after another: a write of an older index does not land over a newer one
    return this.saving = this.saving.then(() => {
      const blob = new Blob([JSON.stringify(this.index)], {type: 'application/json'});
      return this.deps.storage.saveFile(getIndexName(this.deps.userId()), blob);
    }).then(() => {}, (err) => this.deps.log('the index of the downloads was not saved', err));
  }

  private setStatus(key: string, status?: DownloadStatus) {
    if(status && status.state !== 'done') this.statuses.set(key, status);
    else this.statuses.delete(key);
    this.deps.onChange([{id: key, status}]);
  }

  private enqueue(key: string) {
    if(this.queue.includes(key) || this.statuses.get(key)?.state === 'loading') return;
    if(this.fetching.has(key)) {
      this.setStatus(key, {state: 'loading', progress: 0});
      return;
    }

    this.queue.push(key);
    this.setStatus(key, {state: 'waiting'});
  }

  private run() {
    while(this.fetching.size < AT_ONCE && this.queue.length) {
      const key = this.queue.shift();
      this.fetching.add(key);
      this.fetch(key).finally(() => {
        this.fetching.delete(key);
        this.coming.delete(key);
        if(this.isWanted(key) && this.statuses.get(key)?.state !== 'failed') {
          // * refused, and asked for again as it was given up
          this.statuses.delete(key);
          this.enqueue(key);
        }

        this.run();
      });
    }
  }

  private isWanted(key: string) {
    return !!this.index.entries[key] && !this.index.entries[key].doc;
  }

  private async getFile(key: string) {
    const until = Date.now() + PREPARING_LIMIT;
    const {id} = this.index.entries[key].track;
    for(;;) {
      try {
        return await this.deps.getTrackFile(id);
      } catch(err) {
        const wait = +(getErrorType(err).match(/^FLOOD_WAIT_(\d+)/)?.[1] ?? 0) * 1000;
        if((!wait && toMusicError(err) !== 'preparing') || Date.now() >= until) throw err;
        await pause(wait || PREPARING_PAUSE);
        if(!this.isWanted(key)) return;
      }
    }
  }

  private getSize() {
    return Object.values(this.index.entries).reduce((sum, {size}) => sum + (size ?? 0), 0);
  }

  private fits(size: number) {
    const {limit} = this.index;
    return !limit || [...this.coming.values()].reduce((sum, other) => sum + other, this.getSize() + size) <= limit;
  }

  /** Nothing more fits: those that wait would only say the same */
  private async stopAtLimit(key: string) {
    const keys = [key, ...this.queue];
    this.queue = [];
    const status: DownloadStatus = {state: 'failed', error: 'limit'};
    keys.forEach((key) => {
      this.index.entries[key].isOver = true;
      this.statuses.set(key, status);
    });
    this.deps.onChange(keys.map((id) => ({id, status})));
    await this.save();
  }

  private async fetch(key: string) {
    if(!this.isWanted(key)) return;
    this.setStatus(key, {state: 'loading', progress: 0});
    try {
      const file = await this.getFile(key);
      if(!file || !this.isWanted(key)) return;

      const size = +file.doc.size || 0;
      if(!this.fits(size)) {
        await this.stopAtLimit(key);
        return;
      }

      this.coming.set(key, size);
      const promise = this.deps.download(file.doc);
      let told = 0;
      promise.addNotifyListener?.(({done, total}: {done: number, total: number}) => {
        const progress = total ? done / total : 0;
        if(progress - told < .03 || !this.isWanted(key)) return;
        told = progress;
        this.setStatus(key, {state: 'loading', progress});
      });
      const blob = await promise;
      if(!this.isWanted(key)) return;

      await this.deps.storage.saveFile(getFileName(this.deps.userId(), file.track.id), blob);
      this.deps.uncache(file.doc);
      if(!this.isWanted(key)) {
        // * taken back meanwhile
        await this.deleteFile(key);
        return;
      }

      Object.assign(this.index.entries[key], {track: file.track, doc: file.doc, size: blob.size, date: Date.now()});
      await this.save();
      this.setStatus(key, {state: 'done'});
    } catch(err) {
      this.deps.log('a track was not downloaded', err);
      if(this.isWanted(key)) this.setStatus(key, {state: 'failed', error: toDownloadError(err)});
    }
  }

  private async deleteFile(key: string) {
    try {
      await this.deps.storage.delete(getFileName(this.deps.userId(), key));
    } catch(err) {
      this.deps.log('a file was not deleted', err);
    }
  }

  // --- What the tabs ask ---

  /** Where each track stands, by its id */
  public async getStatuses(): Promise<DownloadChange[]> {
    const {entries} = await this.load();
    return Object.keys(entries).map((key) => ({
      id: key,
      status: entries[key].doc ? {state: 'done'} : this.statuses.get(key) ?? {state: 'waiting'}
    }));
  }

  /** Everything kept or on its way, the last first, and the lists it is kept for */
  public async getAll() {
    const {entries, lists, limit} = await this.load();
    const all = Object.values(entries).sort((a, b) => b.date - a.date);
    return {
      tracks: all.map(({track}) => track),
      size: this.getSize(),
      limit: limit ?? 0,
      lists: Object.values(lists)
    };
  }

  /** What is kept already stays, over a smaller limit too; 0 for no limit */
  public async setLimit(limit: number) {
    const index = await this.load();
    index.limit = limit || undefined;
    await this.save();
  }

  /** Keeps tracks, for themselves or for the list they are of */
  public async add(tracks: Track[], list?: DownloadedPart) {
    const {entries, lists} = await this.load();
    const part = list ? keyOfList(list.kind, list.item.id) : ALONE;
    if(list) lists[part] = list;
    for(const track of tracks) {
      const key = '' + track.id;
      const entry = entries[key];
      if(entry) {
        if(!entry.parts.includes(part)) entry.parts.push(part);
        if(entry.doc) continue;
        delete entry.isOver;
      } else {
        entries[key] = {track, date: Date.now(), parts: [part]};
      }

      this.enqueue(key);
    }

    await this.save();
    this.run();
  }

  /** Deletes tracks, whatever they are kept for */
  public async remove(ids: MusicId[]) {
    const {entries, lists} = await this.load();
    const keys = ids.map((id) => '' + id).filter((key) => entries[key]);
    for(const key of keys) delete entries[key];
    this.queue = this.queue.filter((key) => entries[key]);
    // * a list none of whose tracks are left is not kept
    for(const part of Object.keys(lists)) {
      if(!Object.values(entries).some(({parts}) => parts.includes(part))) delete lists[part];
    }

    await this.save();
    // * one asked for again meanwhile stays
    const gone = () => keys.filter((key) => !entries[key]);
    await Promise.all(gone().map((key) => this.deleteFile(key)));
    gone().forEach((key) => this.setStatus(key));
  }

  /** Stops keeping a list: its tracks go, except those kept for something else too */
  public async removeList({kind, item}: DownloadedPart) {
    const {entries, lists} = await this.load();
    const part = keyOfList(kind, item.id);
    const alone: MusicId[] = [];
    for(const entry of Object.values(entries)) {
      if(!entry.parts.includes(part)) continue;
      if(entry.parts.length === 1) alone.push(entry.track.id);
      else entry.parts = entry.parts.filter((other) => other !== part);
    }

    delete lists[part];
    await this.remove(alone);
  }

  public async removeAll() {
    const {entries} = await this.load();
    await this.remove(Object.values(entries).map(({track}) => track.id));
  }

  /** What a tab needs to play a track kept here; nothing for one that is not */
  public async get(id: MusicId) {
    const {entries} = await this.load();
    const {track, doc} = entries['' + id] ?? {};
    return doc && {track, doc, fileName: getFileName(this.deps.userId(), id)};
  }
}

/** Deletes everything an account keeps, as it logs out; the last account's go with all the caches */
export async function wipeDownloads(userId: string | number) {
  const storage = new CacheStorageController('plumaMusic');
  try {
    await storage.timeoutOperation(async(cache) => {
      const requests = await cache.keys();
      const prefix = `/${userId}_`;
      await Promise.all(requests.map((request) => new URL(request.url).pathname.startsWith(prefix) && cache.delete(request)));
    });
  } finally {
    storage.forget();
  }
}
