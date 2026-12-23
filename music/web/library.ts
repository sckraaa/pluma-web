/*
 * What the user has saved, for the hearts of the section: the ids of plumaMusic.getLibraryIds, read
 * once a screen needs them and again whenever the library changes, here or on another device.
 */

import {createRoot, createSignal} from 'solid-js';
import {createStore, reconcile} from 'solid-js/store';
import rootScope from '@lib/rootScope';
import {logger} from '@lib/logger';
import {toastNew} from '@components/toast';
import type {LibraryIds, MusicId, SavedItem} from '@components/plumaMusic/types';

type Kind = keyof LibraryIds;
type Ids = Record<Kind, Record<string, true>>;

const log = logger('PLUMA-MUSIC-LIBRARY');
const KIND_IDS = {track: 'tracks', album: 'albums', artist: 'artists'} as const;

const {ids, setIds, version, setVersion} = createRoot(() => {
  const [ids, setIds] = createStore<Ids>({tracks: {}, albums: {}, artists: {}});
  const [version, setVersion] = createSignal(0);
  return {ids, setIds, version, setVersion};
});

let used = false;
let turn = 0;

const toRecord = (list: MusicId[]) => Object.fromEntries(list.map((id) => ['' + id, true as const]));

async function loadIds() {
  const wanted = ++turn;
  try {
    const {tracks, albums, artists} = await rootScope.managers.appPlumaMusicManager.getLibraryIds();
    if(wanted !== turn) return;
    setIds(reconcile({tracks: toRecord(tracks), albums: toRecord(albums), artists: toRecord(artists)}));
  } catch(err) {
    // * the hearts stay as they are; the next change or the next opening of the section asks again
    log.error('the ids of the library did not load', err);
  }
}

rootScope.addEventListener('pluma_music_library', () => {
  setVersion((version) => version + 1);
  used && loadIds();
});

rootScope.addEventListener('account_switched', () => {
  used = false;
  ++turn;
  setIds(reconcile({tracks: {}, albums: {}, artists: {}}));
});

/** Reads the ids for a screen with hearts */
export function useLibraryIds() {
  if(used) return;
  used = true;
  loadIds();
}

/** The section was closed: the next opening reads the ids again */
export function forgetLibraryIds() {
  used = false;
}

/** Changes with the library: what shows a part of it reads it again */
export const libraryVersion = version;

export function isSaved(item: SavedItem) {
  return item.kind === 'playlist' ? !!item.item.pFlags.creator : !!ids[KIND_IDS[item.kind]]['' + item.item.id];
}

/**
 * Saves or removes; the heart changes at once and goes back when the server refuses. A menu, which
 * closes, has it told: a heart is its own answer, and a toast would take the next press to itself.
 */
export async function toggleSaved(item: SavedItem, save = !isSaved(item), tell?: boolean) {
  const kind = item.kind !== 'playlist' && KIND_IDS[item.kind];
  const mark = (saved: boolean) => kind && setIds(kind, '' + item.item.id, saved ? true : undefined);
  // * an answer on its way was made before this
  ++turn;
  mark(save);
  try {
    await rootScope.managers.appPlumaMusicManager.saveToLibrary(item, !save);
    if(tell) {
      const isTrack = item.kind === 'track';
      toastNew({langPackKey: save ?
        (isTrack ? 'Pluma.Music.AddedToLiked' : 'Pluma.Music.AddedToLibrary') :
        (isTrack ? 'Pluma.Music.RemovedFromLiked' : 'Pluma.Music.RemovedFromLibrary')
      });
    }
  } catch(err) {
    log.error('the library did not take the change', err);
    mark(!save);
    toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
  }
}

