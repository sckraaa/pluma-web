import {Places} from '@components/plumaMusic/places';

const open = [{page: 'root', scroll: 10}, {page: 'artist', scroll: 250}, {page: 'album', scroll: 40}];

describe('the place the music section was left at', () => {
  beforeEach(() => void vi.useFakeTimers());
  afterEach(() => void vi.useRealTimers());

  test('all the pages come back with their scroll, once', () => {
    const places = new Places<string>();
    places.close(open, 2);
    vi.advanceTimersByTime(5);
    places.close(open.slice(0, 2), 1);
    vi.advanceTimersByTime(5);
    places.close(open.slice(0, 1), 0);
    expect(places.take()).toEqual(open);
    expect(places.take()).toEqual([]);
  });

  test('pages closed one by one are not among them', () => {
    const places = new Places<string>();
    places.close(open, 2);
    vi.advanceTimersByTime(500);
    expect(places.take()).toEqual([]);
    places.close(open.slice(0, 2), 1);
    vi.advanceTimersByTime(500);
    places.close(open.slice(0, 1), 0);
    expect(places.take()).toEqual([open[0]]);
  });

  test('the first page stays however many are over it', () => {
    const places = new Places<number>();
    const many = Array.from({length: 30}, (_, page) => ({page, scroll: 0}));
    places.close(many, 0);
    const kept = places.take().map(({page}) => page);
    expect(kept[0]).toBe(0);
    expect(kept[kept.length - 1]).toBe(29);
    expect(kept.length).toBe(9);
  });

  test('another account starts anew', () => {
    const places = new Places<string>();
    places.close(open, 0);
    places.forget();
    expect(places.take()).toEqual([]);
  });
});
