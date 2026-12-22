/*
 * The message a track of the section plays in. The app's player holds its state on a message of a
 * chat; a track of the section has none, so it gets a local one, as the profile playlist does
 * (createFakeAudioMessage), with an id from a range of the section's own.
 */

const LAST_MID = -1e9;
let lastMid = LAST_MID;

/** A new id: no two entries of a queue share one, even of the same track */
export function nextMusicMid() {
  return --lastMid;
}

/** Whether the message is a track of the section. The profile playlist counts down from -1. */
export function isMusicMid(mid: number) {
  return mid < LAST_MID;
}
