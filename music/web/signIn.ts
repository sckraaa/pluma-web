/*
 * The whole library of another music service, after a sign-in on the service's own page (task 166 of
 * the server repository): in a tab of its own, so that nobody but the browser sees the password.
 */

import {createRoot, createSignal} from 'solid-js';
import {toastNew} from '@components/toast';
import pause from '@helpers/schedulers/pause';
import type {PlumaMusicSignIn} from '@layer';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import type {LangPackKey} from '@lib/langPack';
import {logger} from '@lib/logger';
import rootScope from '@lib/rootScope';
import {getErrorType} from '@components/plumaMusic/errors';
import {awaitReturn, Ticket} from '@components/plumaMusic/signInReturn';

const log = logger('PLUMA-MUSIC-SIGN-IN');
const START = 'https://oauth.sckra.dev/music/start/';
/** How often the server is asked whether it has read the library */
const EVERY = 3000;

/** The server's words for what it could not read */
const FAILURES: Record<string, LangPackKey> = {
  EMPTY: 'Pluma.Music.TransferSignInEmpty',
  REFUSED: 'Pluma.Music.TransferSignInRefused',
  LIMITED: 'Pluma.Music.TransferSignInLimited',
  PARTIAL: 'Pluma.Music.TransferSignInPartial',
  TOO_MUCH: 'Pluma.Music.TransferTooMany'
};

/** The service whose library is being read */
export const [reading, setReading] = createRoot(() => createSignal<string>());
/** Grows when a library has been read and its lists are on their way */
export const [readCount, setReadCount] = createRoot(() => createSignal(0));

let stopAwaiting: () => void;

const tell = (langPackKey: LangPackKey) => toastNew({langPackKey});

/** Shows the server the ticket and waits until it has read the library */
export async function finishSignIn({id, ticket}: Ticket) {
  const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
  try {
    let signIn: PlumaMusicSignIn = await appPlumaMusicManager.finishSignIn(id, ticket);
    setReading(signIn.service);
    while(!signIn.pFlags.done) {
      await pause(EVERY);
      try {
        signIn = await appPlumaMusicManager.getSignIn(id);
      } catch(err) {
        // * the server has forgotten it; anything else is the connection, and is asked again
        if(getErrorType(err) === 'MUSIC_SIGN_IN_INVALID') throw err;
        log.warn('the sign-in was not asked for', err);
      }
    }

    setReadCount((count) => count + 1);
    appPlumaMusicManager.libraryChanged();
    if(signIn.error) tell(FAILURES[signIn.error] ?? 'Pluma.Music.TransferSignInFailed');
  } catch(err) {
    log.error('the library was not read', err);
    tell('Pluma.Music.TransferSignInFailed');
  } finally {
    setReading();
  }
}

/** To be called by a press: the browser opens a page for nothing else */
export async function openSignIn(service: string) {
  if(reading()) return;
  const page = window.open('', '_blank');
  if(!page) {
    tell('Pluma.Music.ActionFailed');
    return;
  }

  let id: string;
  try {
    ({id} = await bindManagersToSession(rootScope.managers).appPlumaMusicManager.startSignIn(service));
  } catch(err) {
    page.close();
    throw err;
  }

  // * nothing tells here that the page was closed: a service cuts the tie between the two
  stopAwaiting?.();
  stopAwaiting = awaitReturn(id, (ticket) => {
    stopAwaiting = undefined;
    if(ticket) finishSignIn({id, ticket});
  });
  // * the page of the service has no way to this one
  page.opener = null;
  page.location.href = START + encodeURIComponent(id) + '?web=' + encodeURIComponent(location.host);
}
