/*
 * What people listen to now (task 154 of the server repository, ADR 0077 section 9). The server tells
 * those who see a person's status; whoever comes into view, in the list of chats or as an open chat or
 * profile, is asked about once, many together. A state lasts as long as the server says: the end of
 * the track, or a minute and a half without news of the player.
 */

import {createEffect, createRoot, on} from 'solid-js';
import {createStore, reconcile} from 'solid-js/store';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import {logger} from '@lib/logger';
import rootScope from '@lib/rootScope';
import {appState} from '@stores/appState';
import {getErrorType} from '@components/plumaMusic/errors';
import {isMusicShown} from '@components/plumaMusic/schema';
import type {Listening, Track} from '@components/plumaMusic/types';

const log = logger('PLUMA-MUSIC-LISTENING');
/** The server's limit of people in one request, and the wait for others to be asked with */
const ASK_AT_ONCE = 100;
const ASK_AFTER = 200;

const [people, setPeople] = createRoot(() => createStore<Record<string, Track>>({}));
const timers = new Map<string, number>();
const asked = new Set<UserId>();
let waiting: UserId[] = [];
let askTimer: number;

export function applyListening({userId, track, left}: Listening) {
  const key = '' + userId;
  clearTimeout(timers.get(key));
  timers.delete(key);
  if(!track || left <= 0) {
    setPeople(key, undefined);
    return;
  }

  setPeople(key, reconcile(track));
  timers.set(key, window.setTimeout(() => {
    timers.delete(key);
    setPeople(key, undefined);
  }, left * 1000));
}

function forgetAll() {
  timers.forEach((timer) => clearTimeout(timer));
  timers.clear();
  asked.clear();
  waiting = [];
  setPeople(reconcile({}));
}

async function ask() {
  askTimer = undefined;
  const ids = waiting.splice(0, ASK_AT_ONCE);
  if(!ids.length) return;
  if(waiting.length) askTimer = window.setTimeout(ask, ASK_AFTER);
  try {
    const found = await bindManagersToSession(rootScope.managers).appPlumaMusicManager.getListening(ids);
    found.forEach(applyListening);
  } catch(err) {
    const wait = +(getErrorType(err).match(/^FLOOD_WAIT_(\d+)/)?.[1] ?? 0);
    if(wait) {
      waiting.push(...ids);
      askTimer ??= window.setTimeout(ask, wait * 1000);
      return;
    }

    // * asked again when they next come into view; the updates come without it
    log.warn('who listens to what did not load', err);
    ids.forEach((id) => asked.delete(id));
  }
}

function watch(userId: UserId) {
  if(asked.has(userId) || userId === rootScope.myId.toUserId() || !isMusicShown(appState.appConfig)) return;
  asked.add(userId);
  waiting.push(userId);
  askTimer ??= window.setTimeout(ask, ASK_AFTER);
}

/** The track the person listens to now; reactive */
export function listeningOf(peerId: PeerId): Track | undefined {
  if(!peerId?.isUser()) return;
  const userId = peerId.toUserId();
  watch(userId);
  return people['' + userId];
}

/** Calls back when the person starts another track or stops; returns what ends it */
export function onListeningChange(peerId: PeerId, callback: () => void) {
  return createRoot((dispose) => {
    createEffect(on(() => listeningOf(peerId)?.id, () => callback(), {defer: true}));
    return dispose;
  });
}

rootScope.addEventListener('pluma_music_listening', applyListening);
rootScope.addEventListener('account_switched', forgetAll);
// * updates of this kind are not kept for later: what was missed while away is asked for
rootScope.addEventListener('state_synchronized', () => {
  if(!asked.size) return;
  waiting = [...asked];
  askTimer ??= window.setTimeout(ask, ASK_AFTER);
});
