import {beforeEach, expect, test, vi} from 'vitest';
import {awaitReturn, readTicket} from '@components/plumaMusic/signInReturn';

/** The channel between the tabs of a browser: one hears all but itself */
class Channel extends EventTarget {
  public static all = new Set<Channel>();
  constructor() {
    super();
    Channel.all.add(this);
  }

  public postMessage(data: unknown) {
    for(const other of Channel.all) other !== this && other.dispatchEvent(Object.assign(new Event('message'), {data}));
  }

  public close() {
    Channel.all.delete(this);
  }
}

beforeEach(() => {
  Channel.all.clear();
  vi.stubGlobal('BroadcastChannel', Channel);
});

test('the ticket is read from the fragment of the sign-in alone', () => {
  expect(readTicket('#musicsignin?id=a-1&ticket=b_2')).toEqual({id: 'a-1', ticket: 'b_2'});
  expect(readTicket('#musicsignin?id=a-1')).toEqual({id: 'a-1', ticket: undefined});
  expect(readTicket('#musicsignin')).toEqual({id: '', ticket: undefined});
  for(const other of ['', '#', '#@name', '#123', '#/im?p=@name', '#musicsignins?id=1']) expect(readTicket(other)).toBeUndefined();
});

test('the tab that began a sign-in takes its ticket, once, and no other', () => {
  const page = new Channel(), answers: unknown[] = [], tickets: string[] = [];
  page.addEventListener('message', (e) => answers.push((e as MessageEvent).data));
  awaitReturn('mine', (ticket) => tickets.push(ticket));
  page.postMessage({type: 'returned', id: 'other', ticket: 'x'});
  expect([tickets, answers]).toEqual([[], []]);
  page.postMessage({type: 'returned', id: 'mine', ticket: 't'});
  page.postMessage({type: 'returned', id: 'mine', ticket: 'again'});
  expect(tickets).toEqual(['t']);
  expect(answers).toEqual([{type: 'taken', id: 'mine'}]);
});
