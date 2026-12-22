/** What of the lyrics is sung at a moment */

export type LyricsLine = {time?: number, text: string};

/** The line sung at `time` (seconds): the last one that has begun; -1 before the first */
export function lineAt(lines: readonly LyricsLine[], time: number): number {
  let low = 0, high = lines.length;
  while(low < high) {
    const middle = (low + high) >> 1;
    if(lines[middle].time <= time) low = middle + 1;
    else high = middle;
  }

  return low - 1;
}
