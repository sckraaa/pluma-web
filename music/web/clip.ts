/*
 * The clip of a track (task 155 of the server repository) in the app's own video viewer, which stops
 * the music and brings it back, at its place, once it is closed. The server fetches a clip whole before
 * it gives it, ten or fifteen seconds the first time: that is waited for, visibly.
 */

import {createSignal} from 'solid-js';
import {toastNew} from '@components/toast';
import {NULL_PEER_ID} from '@appManagers/constants';
import pause from '@helpers/schedulers/pause';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import {logger} from '@lib/logger';
import rootScope from '@lib/rootScope';
import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';
import {toMusicError} from '@components/plumaMusic/errors';
import type {Track} from '@components/plumaMusic/types';

const log = logger('PLUMA-MUSIC-CLIP');
const PREPARING_PAUSE = 1500;
const PREPARING_LIMIT = 90e3;

/** `isWanted` stops the waiting: the player was closed, or plays another track */
export function createClip(isWanted: (track: Track) => boolean) {
  const [waits, setWaits] = createSignal(false);

  const open = async(track: Track) => {
    if(waits()) return;
    const {appPlumaMusicManager, appMessagesManager} = bindManagersToSession(rootScope.managers);
    const until = Date.now() + PREPARING_LIMIT;
    setWaits(true);
    try {
      let doc: Awaited<ReturnType<typeof appPlumaMusicManager.getTrackClip>>;
      while(!doc) {
        try {
          doc = await appPlumaMusicManager.getTrackClip(track.id);
        } catch(err) {
          if(toMusicError(err) !== 'preparing' || Date.now() >= until) throw err;
          await pause(PREPARING_PAUSE);
        }

        if(!isWanted(track)) return;
      }

      const message = await appMessagesManager.generateStandaloneOutgoingMessage(NULL_PEER_ID);
      if(!isWanted(track)) return;
      Object.assign(message, {
        id: 0,
        mid: 0,
        fromId: NULL_PEER_ID,
        date: doc.date,
        message: [track.performer, track.title].filter(Boolean).join(' — '),
        media: {_: 'messageMediaDocument', pFlags: {video: true}, document: doc}
      });
      new hotReloadGuard.AppMediaViewer(true)
      .setSearchContext({peerId: NULL_PEER_ID, inputFilter: {_: 'inputMessagesFilterEmpty'}, useSearch: false})
      .openMedia({message});
    } catch(err) {
      if(!isWanted(track)) return;
      log.error('the clip did not open', err);
      toastNew({langPackKey: 'Pluma.Music.ClipUnavailable'});
    } finally {
      setWaits(false);
    }
  };

  return {open, waits};
}
