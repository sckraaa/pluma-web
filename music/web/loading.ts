import {batch, createSignal, onCleanup} from 'solid-js';
import {logger} from '@lib/logger';

const log = logger('PLUMA-MUSIC-SCREEN');

/** Something a screen shows once the server has given it; `reload` keeps what is shown until then */
export function createLoad<T>(load: () => Promise<T>, kept?: T) {
  const [data, setData] = createSignal<T>(kept);
  const [error, setError] = createSignal<unknown>();
  const [loading, setLoading] = createSignal(false);
  let turn = 0;

  const reload = async() => {
    const wanted = ++turn;
    batch(() => {
      setLoading(true);
      setError(undefined);
    });
    try {
      const result = await load();
      if(wanted === turn) setData(() => result);
    } catch(err) {
      if(wanted !== turn) return;
      log.error('a screen did not load', err);
      setError(() => err);
    } finally {
      if(wanted === turn) setLoading(false);
    }
  };

  onCleanup(() => ++turn);
  reload();
  return {data, setData, error, loading, reload};
}

export type Page<T> = {items: T[], count?: number, next?: string};

/** A list read by pages, by the server's own offsets */
export function createPaged<T>(load: (offset: string) => Promise<Page<T>>) {
  const [items, setItems] = createSignal<T[]>([]);
  const [count, setCount] = createSignal<number>();
  const [error, setError] = createSignal<unknown>();
  const [loaded, setLoaded] = createSignal(false);
  const [next, setNext] = createSignal<string>();
  let turn = 0;
  let loading: Promise<void>;

  /** Reads from `offset` until the list has `least` items or ends, and shows them together */
  const loadPages = (offset: string, least = 0) => {
    const wanted = turn;
    setError(undefined);
    const run = async() => {
      const found: T[] = offset ? [...items()] : [];
      let page: Page<T>;
      do {
        page = await load(page ? page.next : offset);
        if(wanted !== turn) return;
        found.push(...page.items);
      } while(page.next && found.length < least);

      batch(() => {
        setItems(found);
        setCount(page.count);
        setNext(page.next);
        setLoaded(true);
      });
    };
    const promise = loading = run().finally(() => {
      if(loading === promise) loading = undefined;
    });
    return promise;
  };

  const report = (err: unknown) => {
    log.error('a page of a list did not load', err);
    setError(() => err);
  };

  /** Reads the list anew, as far as it is shown; it stays on the screen until the answer */
  const reload = () => {
    ++turn;
    return loadPages('', items().length).catch(report);
  };

  const loadMore = () => {
    if(loading || !loaded() || !next() || error()) return;
    return loadPages(next()).catch(report);
  };

  /** What failed last: the list or its next page */
  const retry = () => loaded() && next() ? loadPages(next()).catch(report) : reload();

  /** The pages that are not here yet, to play the whole list */
  const loadRest = async() => {
    await loading;
    const from = items().length, wanted = turn;
    while(next() && wanted === turn) await loadPages(next());
    return wanted === turn ? items().slice(from) : [];
  };

  onCleanup(() => ++turn);
  reload();
  return {items, setItems, count, error, loaded, hasMore: () => !!next(), reload, retry, loadMore, loadRest};
}
