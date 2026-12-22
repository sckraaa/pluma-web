import type {MyDocument} from '@appManagers/appDocsManager';
import appMediaPlaybackController from '@components/appMediaPlaybackController';
import createFakeAudioMessage from '@components/wrappers/fakeAudioMessage';
import {toastNew} from '@components/toast';
import appDownloadManager from '@lib/appDownloadManager';
import {logger} from '@lib/logger';
import rootScope from '@lib/rootScope';
import {PLAY_ERROR_KEYS} from '@components/plumaMusic/errors';
import {MusicPlayer} from '@components/plumaMusic/playerCore';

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

const musicPlayer = new MusicPlayer({
  controller: appMediaPlaybackController,
  getTrackFile: (id) => rootScope.managers.appPlumaMusicManager.getTrackFile(id),
  getRadio: (seed) => rootScope.managers.appPlumaMusicManager.getRadio(seed),
  report: (id, position, state) => {
    rootScope.managers.appPlumaMusicManager.reportPlayback({player: PLAYER_ID, id, position, state});
  },
  createMessage: (doc, mid) => {
    loadArtwork(doc, mid);
    return createFakeAudioMessage({doc, peerId: rootScope.myId, mid});
  },
  prepareDocument: (doc) => {
    return doc.supportsStreaming ? Promise.resolve() : appDownloadManager.downloadMediaURL({media: doc});
  },
  notify: (error) => toastNew({langPackKey: PLAY_ERROR_KEYS[error]}),
  log: log.warn
});

// * the queue, the files and what was reported are the account's that was left
rootScope.addEventListener('account_switched', () => musicPlayer.release());

export default musicPlayer;
