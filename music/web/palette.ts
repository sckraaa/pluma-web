/*
 * The colours of generated covers and of the coloured cards. Eight families in an order where
 * neighbours are 135 degrees of hue apart; what stands in a row takes them by its place, so two
 * neighbours never look alike, whatever their pictures are.
 */

export type Colors = readonly [from: string, to: string, light: string];

export const FAMILIES: readonly Colors[] = [
  ['#ff453a', '#ff7a59', '#ffb199'],
  ['#1fb86a', '#6bd66b', '#c6f432'],
  ['#4b5bff', '#6e8bff', '#a7b8ff'],
  ['#ff9f0a', '#ffc53d', '#ffe58a'],
  ['#00b8b0', '#2ed3c6', '#9af0e6'],
  ['#ff3d9a', '#ff6fb5', '#ffb3d9'],
  ['#a4d420', '#c9f04d', '#eafb9a'],
  ['#0a84ff', '#46a6ff', '#9dd0ff']
];

/** Where a row starts: the rows under one another start apart too */
export const ROW_STARTS = {
  picks: 1,
  mixes: 0,
  stations: 3,
  recent: 7,
  albums: 2,
  artists: 6,
  playlists: 5,
  charts: 1,
  categories: 0
};

export type ColorRow = keyof typeof ROW_STARTS;

export function getColorsAt(row: ColorRow, place: number): Colors {
  return FAMILIES[(ROW_STARTS[row] + place) % FAMILIES.length];
}

/** The colours of something that stands alone, by its id */
export function getColorsOf(id: string | number): Colors {
  let hash = 7;
  for(const char of '' + id) hash = (hash * 31 + char.charCodeAt(0)) & 0xfffff;
  return FAMILIES[hash % FAMILIES.length];
}
