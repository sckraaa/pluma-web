/*
 * The order of a queue, apart from what plays it. A track the source has lost stays in its place,
 * and playing goes past it.
 */

export type QueueEntry<T> = {
  mid: number,
  track: T
};

type Playable<T> = (track: T) => boolean;

/**
 * The entry `length` playable places from `index`, forward or back, round the end of the queue;
 * -1 when no other entry can play.
 */
export function jumpInQueue<T>(entries: readonly QueueEntry<T>[], index: number, length: number, canPlay: Playable<T>): number {
  const step = length < 0 ? -1 : 1;
  let left = Math.abs(length), found = -1;
  for(let i = 1; left && i < entries.length; ++i) {
    const at = ((index + step * i) % entries.length + entries.length) % entries.length;
    if(!canPlay(entries[at].track)) continue;
    found = at;
    --left;
  }

  return left ? -1 : found;
}

/** The entry that plays after `index` when the queue is not repeated; -1 at its end */
export function followingInQueue<T>(entries: readonly QueueEntry<T>[], index: number, canPlay: Playable<T>): number {
  return entries.findIndex((entry, at) => at > index && canPlay(entry.track));
}

/** The playable entries on one side of `index`, and with `withOther` those of the other side beyond them */
export function sideOfQueue<T, E extends QueueEntry<T>>(
  entries: readonly E[],
  index: number,
  after: boolean,
  withOther: boolean,
  canPlay: Playable<T>
): E[] {
  const next = entries.slice(index + 1), previous = entries.slice(0, Math.max(index, 0));
  const side = after ?
    [...next, ...(withOther ? previous : [])] :
    [...(withOther ? next : []), ...previous];
  return side.filter((entry) => canPlay(entry.track));
}

/** A copy in a random order (Fisher-Yates) */
export function shuffle<T>(items: readonly T[], random = Math.random): T[] {
  const out = items.slice();
  for(let i = out.length - 1; i > 0; --i) {
    const j = Math.floor(random() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }

  return out;
}
