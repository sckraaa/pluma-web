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
import type {DownloadChange, DownloadedListState, DownloadedPart, DownloadError, DownloadStatus, Lyrics, MusicId, Track} from '@components/plumaMusic/types';

/** The server's own load is the limit, not a quota: a list goes a track or two at a time */
const AT_ONCE = 2;
/**
 * More than this in the queue is a whole library. Most of its tracks the server has to fetch first, and
 * it would be refused by where they come from: they go one by one, this far apart. One that the server
 * had at hand (it answered at once) makes nobody wait.
 */
const LONG_QUEUE = 50;
const LONG_QUEUE_GAP = 10e3;
const AT_HAND = 1000;
/** The index of a library is megabytes: with a long queue it is written this rarely */
const LONG_QUEUE_SAVE = 30e3;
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
  lists: Record<string, DownloadedPart & {isStopped?: boolean}>,
  /** How much may be kept, in bytes; nothing for as much as there is room for */
  limit?: number
};

export type DownloadsDeps = {
  userId: () => string | number,
  storage: Pick<CacheStorageController, 'getFile' | 'saveFile' | 'delete'>,
  getTrackFile: (id: MusicId) => Promise<{track: Track, doc: MyDocument}>,
  download: (doc: MyDocument) => CancellablePromise<Blob>,
  getLyrics: (id: MusicId) => Promise<Lyrics>,
  /** Takes the file out of the cache it was downloaded through */
  uncache: (doc: MyDocument) => void,
  onChange: (changes: DownloadChange[]) => void,
  log: (...args: any[]) => void
};

export const getFileName = (userId: string | number, id: MusicId) => `${userId}_${id}`;
const getLyricsName = (userId: string | number, id: MusicId) => `${userId}_${id}_lyrics`;
const getIndexName = (userId: string | number) => `${userId}_index`;
const keyOfList = (kind: DownloadedPart['kind'], id: MusicId) => `${kind}_${id}`;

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
  /** When a long queue may go on */
  private nextAt = 0;
  private nextTimer: ReturnType<typeof setTimeout>;
  private savedAt = 0;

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
      const waiting: string[] = [];
      Object.entries(this.index.entries).forEach(([key, {doc, isOver}]) => {
        if(isOver) this.statuses.set(key, {state: 'failed', error: 'limit'});
        else if(!doc) waiting.push(key);
      });
      this.enqueue(waiting);
      this.run();
      return this.index;
    });
  }

  /** After a file has come: lost with a closed browser, the file is only fetched again */
  private saveSoon() {
    if(this.queue.length > LONG_QUEUE && Date.now() - this.savedAt < LONG_QUEUE_SAVE) return;
    return this.save();
  }

  private save() {
    this.savedAt = Date.now();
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

  private enqueue(keys: string[]) {
    const queued = new Set(this.queue);
    const changes: DownloadChange[] = [];
    for(const key of keys) {
      if(queued.has(key) || this.statuses.get(key)?.state === 'loading') continue;
      const status: DownloadStatus = this.fetching.has(key) ? {state: 'loading', progress: 0} : {state: 'waiting'};
      if(status.state === 'waiting') {
        queued.add(key);
        this.queue.push(key);
      }

      this.statuses.set(key, status);
      changes.push({id: key, status});
    }

    if(changes.length) this.deps.onChange(changes);
  }

  private run() {
    clearTimeout(this.nextTimer);
    while(this.queue.length) {
      const isLong = this.queue.length > LONG_QUEUE;
      if(this.fetching.size >= (isLong ? 1 : AT_ONCE)) return;
      const wait = this.nextAt - Date.now();
      if(isLong && wait > 0) {
        this.nextTimer = setTimeout(() => this.run(), wait);
        return;
      }

      const key = this.queue.shift();
      this.nextAt = Date.now() + LONG_QUEUE_GAP;
      this.fetching.add(key);
      this.fetch(key).finally(() => {
        this.fetching.delete(key);
        this.coming.delete(key);
        if(this.isWanted(key) && this.statuses.get(key)?.state !== 'failed') {
          // * refused, and asked for again as it was given up
          this.statuses.delete(key);
          this.enqueue([key]);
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

  /** Nothing more fits, the limit or the disk: those that wait would only say the same */
  private async stopAtLimit(key: string, error: 'limit' | 'space') {
    const keys = [key, ...this.queue];
    this.queue = [];
    const status: DownloadStatus = {state: 'failed', error};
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
      const asked = Date.now();
      const file = await this.getFile(key);
      if(Date.now() - asked < AT_HAND) this.nextAt = 0;
      if(!file || !this.isWanted(key)) return;

      const size = +file.doc.size || 0;
      if(!this.fits(size)) {
        await this.stopAtLimit(key, 'limit');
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
      await this.saveSoon();
      this.setStatus(key, {state: 'done'});
      this.fetchLyrics(file.track.id).catch((err) => this.deps.log('the words of a track were not kept', err));
    } catch(err) {
      this.deps.log('a track was not downloaded', err);
      if(!this.isWanted(key)) return;
      const error = toDownloadError(err);
      if(error === 'space') await this.stopAtLimit(key, error);
      else this.setStatus(key, {state: 'failed', error});
    }
  }

  private async deleteFile(key: string) {
    try {
      const userId = this.deps.userId();
      await Promise.all([getFileName(userId, key), getLyricsName(userId, key)].map((name) => this.deps.storage.delete(name)));
    } catch(err) {
      this.deps.log('a file was not deleted', err);
    }
  }

  /** The words from the server, kept beside the file of a track that is here */
  private async fetchLyrics(id: MusicId) {
    const lyrics = await this.deps.getLyrics(id);
    if(this.index.entries['' + id]?.doc) {
      const blob = new Blob([JSON.stringify(lyrics)], {type: 'application/json'});
      await this.deps.storage.saveFile(getLyricsName(this.deps.userId(), id), blob);
    }

    return lyrics;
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

  /** How far a list is; nothing for one that is not kept */
  public async getListState({kind, item}: DownloadedPart): Promise<DownloadedListState | undefined> {
    const {entries, lists} = await this.load();
    const part = keyOfList(kind, item.id);
    if(!lists[part]) return;
    const state = {total: 0, done: 0, waiting: 0, size: 0, isStopped: !!lists[part].isStopped};
    for(const key in entries) {
      const {parts, doc, size} = entries[key];
      if(!parts.includes(part)) continue;
      ++state.total;
      state.size += size ?? 0;
      if(doc) ++state.done;
      else if(this.statuses.get(key)?.state !== 'failed') ++state.waiting;
    }

    return state;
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
    if(list) lists[part] = {...list};
    const wanted: string[] = [];
    // * the index is in the order of the list, and the queue too
    const now = Date.now();
    for(const track of tracks) {
      const key = '' + track.id;
      const entry = entries[key];
      if(entry) {
        if(!entry.parts.includes(part)) entry.parts.push(part);
        if(entry.doc) continue;
        delete entry.isOver;
      } else {
        entries[key] = {track, date: now, parts: [part]};
      }

      wanted.push(key);
    }

    this.enqueue(wanted);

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
    const left = gone();
    left.forEach((key) => this.statuses.delete(key));
    // * with no track left to tell of, the list itself has changed
    this.deps.onChange(left.map((id) => ({id})));
  }

  /** Takes tracks out of a list; answers those that nothing else keeps */
  private leave(part: string, isLeaving: (entry: Entry) => boolean) {
    const alone: MusicId[] = [];
    for(const entry of Object.values(this.index.entries)) {
      if(!entry.parts.includes(part) || !isLeaving(entry)) continue;
      if(entry.parts.length === 1) alone.push(entry.track.id);
      else entry.parts = entry.parts.filter((other) => other !== part);
    }

    return alone;
  }

  /** Stops keeping a list: its tracks go, except those kept for something else too */
  public async removeList({kind, item}: DownloadedPart) {
    const {lists} = await this.load();
    const part = keyOfList(kind, item.id);
    const alone = this.leave(part, () => true);
    delete lists[part];
    await this.remove(alone);
  }

  /** Stops the download of a list: what is here stays, and the rest is not waited for */
  public async stopList({kind, item}: DownloadedPart) {
    const {lists} = await this.load();
    const part = keyOfList(kind, item.id);
    if(!lists[part]) return;
    lists[part].isStopped = true;
    await this.remove(this.leave(part, ({doc}) => !doc));
  }

  public async removeAll() {
    const {entries} = await this.load();
    await this.remove(Object.values(entries).map(({track}) => track.id));
  }

  /** The words of a track: of one kept here at once and without a network; they are made better on the server, and come next time */
  public async getLyrics(id: MusicId): Promise<Lyrics> {
    // * a browser that keeps nothing still shows them
    const index = await this.load().catch(() => {});
    if(!index) return this.deps.getLyrics(id);
    const fetching = this.fetchLyrics(id);
    if(!index.entries['' + id]?.doc) return fetching;
    try {
      const lyrics: Lyrics = await this.deps.storage.getFile(getLyricsName(this.deps.userId(), id), 'json');
      if(!lyrics.lines.length) return await fetching.catch(() => lyrics);
      fetching.catch((err) => this.deps.log('the kept words were not brought up to date', err));
      return lyrics;
    } catch(err) {
      // * kept before the words were, or no longer there
      return fetching;
    }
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
