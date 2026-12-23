import {createEffect, createRoot, on, onCleanup} from 'solid-js';
import type {MyDocument} from '@appManagers/appDocsManager';
import appMediaPlaybackController from '@components/appMediaPlaybackController';
import createFakeAudioMessage from '@components/wrappers/fakeAudioMessage';
import {toastNew} from '@components/toast';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import apiManagerProxy from '@lib/apiManagerProxy';
import appDownloadManager from '@lib/appDownloadManager';
import {logger} from '@lib/logger';
import rootScope from '@lib/rootScope';
import {appState} from '@stores/appState';
import {isFileTrack} from '@components/plumaMusic/chatQueue';
import {openDownloaded} from '@components/plumaMusic/downloaded';
import {MusicError, PLAY_ERROR_KEYS} from '@components/plumaMusic/errors';
import {MusicPlayer, PlayerEntry, TrackFile} from '@components/plumaMusic/playerCore';
import {createPreview} from '@components/plumaMusic/preview';
import type {Track} from '@components/plumaMusic/types';

const log = logger('PLUMA-MUSIC');
/** This tab among the tabs of the browser (AppPlumaMusicManager.reportPlayback) */
const PLAYER_ID = '' + Math.random();

/**
 * The cover for the lock screen and the media panel of the system. Upstream's player sets it with the
 * names when the picture is at hand; one that comes later has them set again.
 */
async function loadArtwork(doc: MyDocument, mid: number) {
  const thumb = doc.thumbs?.[doc.thumbs.length - 1];
  if(!thumb || 'bytes' in thumb) return;
  try {
    await appDownloadManager.downloadMediaURL({media: doc, thumb});
    if(appMediaPlaybackController.getPlayingDetails()?.message.mid === mid) {
      appMediaPlaybackController.setCurrentMediadata();
    }
  } catch(err) {
    log.warn('the cover did not load', err);
  }
}

const notify = (error: MusicError) => toastNew({langPackKey: PLAY_ERROR_KEYS[error]});

const musicPlayer = new MusicPlayer({
  controller: appMediaPlaybackController,
  getTrackFile: async(id) => {
    const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
    return await openDownloaded(id) ?? appPlumaMusicManager.getTrackFile(id);
  },
  getRadio: (seed) => rootScope.managers.appPlumaMusicManager.getRadio(seed),
  report: (id, position, state) => {
    rootScope.managers.appPlumaMusicManager.reportPlayback({player: PLAYER_ID, id, position, state});
  },
  isAutoplay: () => (appState.plumaMusicAutoplay ?? true) && !appMediaPlaybackController.round,
  createMessage: (doc, mid) => {
    loadArtwork(doc, mid);
    return createFakeAudioMessage({doc, peerId: rootScope.myId, mid});
  },
  prepareDocument: (doc) => {
    return doc.supportsStreaming ? Promise.resolve() : appDownloadManager.downloadMediaURL({media: doc});
  },
  notify,
  log: log.warn
});

// * the queue, the files and what was reported are the account's that was left
rootScope.addEventListener('account_switched', () => {
  isPlaceAsked = false;
  musicPlayer.release();
});

// * the messages the queue came from are gone: as upstream's own, it stops with the one that plays
rootScope.addEventListener('history_delete', ({peerId, msgs}) => {
  const isDeleted = ({source}: PlayerEntry) => source?.peerId === peerId && msgs.has(source.mid);
  const {currentEntry} = musicPlayer;
  if(currentEntry && isDeleted(currentEntry)) closePlayer();
  else musicPlayer.remove(isDeleted);
});

/** Closes the player: whatever the app's player holds, or, with nothing in it yet, the queue alone */
export function closePlayer() {
  appMediaPlaybackController.stop(undefined, true);
  musicPlayer.release();
}

/** The address a document plays from: a stream, or the whole file where the browser has no streams */
export async function getFileURL({doc, url}: Pick<TrackFile, 'doc' | 'url'>) {
  if(url) return url;
  return doc.supportsStreaming ? apiManagerProxy.getCacheContext(doc).url : await appDownloadManager.downloadMediaURL({media: doc}) as string;
}

/** Plays moments of a track while its timecode is chosen (preview.ts) */
export const startPreview = (track: Track) => createPreview(track, {
  player: musicPlayer,
  createMedia: () => new Audio(),
  createMessage: (doc, mid) => createFakeAudioMessage({doc, peerId: rootScope.myId, mid}),
  getURL: getFileURL,
  takeTurn: (media, message) => {
    const giveBack = appMediaPlaybackController.setSingleMedia({media, message});
    return () => giveBack();
  },
  prepare: (media) => {
    media.volume = Math.min(1, appMediaPlaybackController.volume);
    media.muted = appMediaPlaybackController.muted;
  },
  notify,
  log: log.warn
});

/** What the server keeps of a queue, and how much of that is before the track */
const KEPT_TRACKS = 200;
const KEPT_BEFORE = 50;
const KEEP_EVERY = 30e3;

let isPlaceAsked = false;

/** Shows what was listened to last, on any device of the user, where it was left */
export async function restorePlace() {
  if(isPlaceAsked || musicPlayer.state.index >= 0) return;
  isPlaceAsked = true;
  try {
    const {queue, index, position} = await rootScope.managers.appPlumaMusicManager.getSavedPlayer();
    // * the section may be played, or another account opened, while the answer is on its way
    if(isPlaceAsked) musicPlayer.restore(queue, index, position);
  } catch(err) {
    log.warn('where the music was left is not known', err);
    isPlaceAsked = false;
  }
}

function keepPlace() {
  const {entries, index} = musicPlayer.state;
  const track = musicPlayer.current;
  // * the files of a chat are not of the catalog
  if(!track || isFileTrack(track)) return;
  const tracks = entries.map(({track}) => track).filter((other) => !isFileTrack(other));
  const place = tracks.indexOf(entries[index].track);
  const from = Math.max(0, Math.min(place - KEPT_BEFORE, tracks.length - KEPT_TRACKS));
  rootScope.managers.appPlumaMusicManager.savePlayer(
    tracks.slice(from, from + KEPT_TRACKS).map(({id}) => id),
    place - from,
    musicPlayer.time
  ).catch((err) => log.warn('where the music is was not kept', err));
}

createRoot(() => {
  const {state} = musicPlayer;
  createEffect(on([() => state.status, () => state.index], ([status], before) => {
    if(!before) return;
    // * what was restored is there already
    if(status === 'playing' || (status === 'paused' && before[0] === 'playing')) keepPlace();
    if(status !== 'playing') return;
    const timer = setInterval(keepPlace, KEEP_EVERY);
    onCleanup(() => clearInterval(timer));
  }));
});
window.addEventListener('pagehide', () => musicPlayer.state.status === 'playing' && keepPlace());

export default musicPlayer;
