/*
 * The downloads as a tab sees them: where each track stands, and the file to play one from. The files
 * themselves are the worker's (downloads.ts).
 */

import {createEffect, createRoot, createSignal, on, onCleanup} from 'solid-js';
import {createStore, reconcile} from 'solid-js/store';
import confirmationPopup from '@components/confirmationPopup';
import {toastNew} from '@components/toast';
import formatBytes from '@helpers/formatBytes';
import {i18n, LangPackKey} from '@lib/langPack';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import CacheStorageController from '@lib/files/cacheStorage';
import {logger} from '@lib/logger';
import rootScope from '@lib/rootScope';
import type {TrackFile} from '@components/plumaMusic/playerCore';
import type {DownloadChange, DownloadedListState, DownloadedPart, DownloadStatus, MusicId, Track} from '@components/plumaMusic/types';

const log = logger('PLUMA-MUSIC-DOWNLOADS');
/** The addresses of the files opened last: the one that plays, the next, and those just left */
const KEPT_URLS = 6;
/** More tracks than this are gigabytes and hours: it is asked first */
const ASKED_FROM = 50;
/** Bytes of a second of a track, on the average of what the server gives (219 kbit/s) */
const BYTES_PER_SECOND = 219e3 / 8;

/** The tracks the user has saved, as a list to keep */
export const LIKED_PART: DownloadedPart = {kind: 'liked', item: {id: 'all'}};

const {statuses, setStatuses, version, setVersion} = createRoot(() => {
  const [statuses, setStatuses] = createStore<Record<string, DownloadStatus>>({});
  const [version, setVersion] = createSignal(0);
  return {statuses, setStatuses, version, setVersion};
});

let loading: Promise<void>;

function show(changes: DownloadChange[]) {
  changes.forEach(({id, status}) => setStatuses('' + id, status && reconcile(status)));
  if(changes.some(({status}) => status?.state !== 'loading')) setVersion((version) => version + 1);
}

function apply(changes: DownloadChange[]) {
  show(changes);
  if(changes.some(({status}) => status?.error === 'limit')) toastNew({langPackKey: 'Pluma.Music.DownloadLimit'});
}

function load() {
  return loading ??= bindManagersToSession(rootScope.managers).appPlumaMusicManager.getDownloadStatuses().then(show, (err) => {
    loading = undefined;
    log.error('the downloads did not load', err);
  });
}

rootScope.addEventListener('pluma_music_downloads', apply);
rootScope.addEventListener('account_switched', () => {
  loading = undefined;
  setStatuses(reconcile({}));
});

/** Where the download of a track stands; nothing for one that is not kept. Reactive */
export function downloadOf(id: MusicId): DownloadStatus | undefined {
  load();
  return statuses['' + id];
}

/** Changes with what is kept, and not with every percent */
export const downloadsVersion = version;

/** How far a kept list is, however much of it the screen has; nothing for one that is not kept. Reactive */
export function createListState(part: () => DownloadedPart) {
  const [state, setState] = createSignal<DownloadedListState>();
  let turn = 0;
  createEffect(on([version, () => part().kind, () => part().item.id], async() => {
    const wanted = ++turn;
    try {
      const state = await rootScope.managers.appPlumaMusicManager.getDownloadedListState(part());
      if(wanted === turn) setState(state);
    } catch(err) {
      log.error('the state of a list did not load', err);
    }
  }));
  onCleanup(() => ++turn);
  return state;
}

/** How many tracks and how much of them, under the question of a list */
function describe(count: number, size: number, isAbout?: boolean, text?: LangPackKey) {
  const description = document.createElement('div');
  description.append(i18n('Pluma.Music.Tracks'), ': ' + count + (isAbout ? ' · ≈ ' : ' · '), formatBytes(size, 1));
  if(text) description.append(document.createElement('br'), i18n(text));
  return description;
}

/** Whether to keep tracks: of a long list how much there is of it is said before */
export async function confirmDownload(tracks: Track[]) {
  const wanted = tracks.filter(({id}) => downloadOf(id)?.state !== 'done');
  if(wanted.length <= ASKED_FROM) return true;
  const size = wanted.reduce((sum, {duration}) => sum + duration, 0) * BYTES_PER_SECOND;
  return ask({
    titleLangKey: 'Pluma.Music.DownloadAll',
    description: describe(wanted.length, size, true, 'Pluma.Music.DownloadAllText'),
    button: {langKey: 'Pluma.Music.Download'}
  });
}

/** Whether to take a list off this browser; a short one comes back soon, and goes with no question */
export async function confirmRemoval({done, size}: DownloadedListState) {
  if(done <= ASKED_FROM) return true;
  return ask({
    titleLangKey: 'Pluma.Music.RemoveDownload',
    description: describe(done, size),
    button: {langKey: 'Delete', isDanger: true}
  });
}

const ask = (options: Parameters<typeof confirmationPopup>[0]) => confirmationPopup(options).then(() => true, () => false);

export async function startDownload(tracks: Track[], list?: DownloadedPart) {
  // * asked once, on the first download; refused, the files are kept all the same, until the browser wants the room
  navigator.storage?.persist?.().catch((err) => log.warn('the storage may be cleared by the browser', err));
  try {
    await rootScope.managers.appPlumaMusicManager.addDownloads(tracks, list);
  } catch(err) {
    log.error('the download did not start', err);
    toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
  }
}

export async function removeDownloads(ids: MusicId[]) {
  try {
    await rootScope.managers.appPlumaMusicManager.removeDownloads(ids);
  } catch(err) {
    log.error('the downloads were not removed', err);
    toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
  }
}

/** What is here stays, and the rest is not waited for */
export async function stopDownloadedList(list: DownloadedPart) {
  try {
    await rootScope.managers.appPlumaMusicManager.stopDownloadedList(list);
  } catch(err) {
    log.error('the list was not stopped', err);
    toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
  }
}

export async function removeDownloadedList(list: DownloadedPart) {
  try {
    await rootScope.managers.appPlumaMusicManager.removeDownloadedList(list);
  } catch(err) {
    log.error('the list was not removed', err);
    toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
  }
}

/** A press of the button of a track: it is downloaded, tried again, or taken off this device */
export function toggleDownload(track: Track) {
  const state = downloadOf(track.id)?.state;
  return state === 'done' || state === 'loading' || state === 'waiting' ? removeDownloads([track.id]) : startDownload([track]);
}

const storage = new CacheStorageController('plumaMusic');
/** By the track, the last opened at the end: the next one is asked for on every start of the one that plays */
const urls = new Map<string, string>();

/** The file of a track kept here, to play it without the network; nothing for one that is not, or whose file is gone */
export async function openDownloaded(id: MusicId): Promise<TrackFile | undefined> {
  const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
  await load();
  if(statuses['' + id]?.state !== 'done') return;
  const kept = await appPlumaMusicManager.getDownload(id);
  if(!kept) return;
  try {
    const blob: Blob = await storage.getFile(kept.fileName);
    const url = urls.get(kept.fileName) ?? URL.createObjectURL(new Blob([blob], {type: kept.doc.mime_type}));
    urls.delete(kept.fileName);
    urls.set(kept.fileName, url);
    [...urls].slice(0, -KEPT_URLS).forEach(([name, url]) => {
      urls.delete(name);
      URL.revokeObjectURL(url);
    });
    return {track: kept.track, doc: kept.doc, url};
  } catch(err) {
    log.error('a downloaded file did not open', err);
    // * the browser has cleared it: it is not kept any more; either way the track plays from the server
    if((err as ApiError)?.type === 'NO_ENTRY_FOUND') removeDownloads([id]);
  }
}
