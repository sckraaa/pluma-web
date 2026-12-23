/*
 * What the browser brings back from the sign-in to another music service: the page the sign-in ends
 * on opens this site with a ticket in the fragment, which goes to no server and into no log. It is
 * read before the app starts (src/index.ts), so that neither the address nor the history keeps it.
 *
 * The tab the sign-in was begun in is asked first: when it is still there it takes the ticket, and
 * this one, opened for the sign-in alone, is closed.
 */

const HASH = '#musicsignin';
/** How long the tab that began the sign-in is waited for */
const ANSWER = 1500;

export type Ticket = {id: string, ticket: string};
type Said = {type: 'returned', id: string, ticket?: string} | {type: 'taken', id: string};

const CHANNEL = 'pluma-music-sign-in';

export function readTicket(hash: string): {id: string, ticket?: string} | undefined {
  const [name, query] = hash.split('?');
  if(name !== HASH) return;
  const params = new URLSearchParams(query);
  return {id: params.get('id') ?? '', ticket: params.get('ticket') || undefined};
}

/** Says the end of a sign-in to the other tabs; true when the one that began it has taken it */
function handOver(returned: {id: string, ticket?: string}): Promise<boolean> {
  return new Promise((resolve) => {
    const channel = new BroadcastChannel(CHANNEL);
    const finish = (isTaken: boolean) => {
      clearTimeout(timer);
      channel.close();
      resolve(isTaken);
    };
    const timer = setTimeout(() => finish(false), ANSWER);
    channel.addEventListener('message', ({data}: MessageEvent<Said>) => {
      if(data.type === 'taken' && data.id === returned.id) finish(true);
    });
    const said: Said = {type: 'returned', ...returned};
    channel.postMessage(said);
  });
}

/** Waits in this tab for the end of a sign-in it has begun. `onReturn` gets no ticket when it was refused */
export function awaitReturn(id: string, onReturn: (ticket?: string) => void) {
  const channel = new BroadcastChannel(CHANNEL);
  channel.addEventListener('message', ({data}: MessageEvent<Said>) => {
    if(data.type !== 'returned' || data.id !== id) return;
    const said: Said = {type: 'taken', id};
    channel.postMessage(said);
    channel.close();
    onReturn(data.ticket);
  });
  return () => channel.close();
}

/** This tab has come from a sign-in: with its ticket, unless another tab has taken it */
export let returned: Promise<{ticket?: Ticket}> | undefined;

const read = readTicket(location.hash);
if(read) {
  history.replaceState(history.state, '', location.pathname + location.search);
  returned = handOver(read).then((isTaken) => {
    // * a browser may keep a tab its script did not open; it is a tab of the app then
    if(isTaken) window.close();
    return {ticket: !isTaken && read.ticket ? {id: read.id, ticket: read.ticket} : undefined};
  });
}
