/*
 * Sending the section's items to chats (task 152 of the server repository): the app's own window of
 * forwarding, with the timecode over its field when what goes is one track. An item of the section
 * goes as a message of its own; a message with a track is forwarded, with the timecode in the request.
 */

import {createRoot, createSignal, JSX} from 'solid-js';
import type {Message} from '@layer';
import type {ReadingManagers} from '@lib/managers';
import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';
import {getMusicInput, getMusicItem, isMusicMedia, makeMusicMedia, MusicItem, MusicMedia} from '@components/plumaMusic/media';
import {TimecodeOption} from '@components/plumaMusic/timecode';
import type {Track} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/share.module.scss';

/** What the window of forwarding (popups/forward.tsx) asks of the section */
export type ForwardMusic = {
  /** What goes as a message of its own; nothing where the messages are forwarded */
  getMedia: () => MusicMedia | undefined,
  /** The timecode of the forwarded message */
  getTimecode: () => number | undefined,
  /** Over the field of the window */
  panel?: () => JSX.Element,
  onClose: () => void
};

export {getMusicInput};

function createTimecode(track: Track, startAt: number | undefined, suggested: number) {
  return createRoot((dispose) => {
    const [value, setValue] = createSignal(startAt);
    const panel = () => (
      <div class={styles.panel}>
        <TimecodeOption track={track} value={value()} suggested={suggested} onChange={setValue} />
      </div>
    );
    return {value, panel, dispose};
  });
}

/** Opens the window for an item of the section; a track may start from a moment, `at` is the one suggested */
export function shareMusic(item: MusicItem, at = 0) {
  const timecode = item.kind === 'track' && item.item.duration > 1 ? createTimecode(item.item, undefined, at) : undefined;
  return hotReloadGuard.showForwardPopup(undefined, undefined, undefined, undefined, undefined, undefined, {
    getMedia: () => makeMusicMedia(item, timecode?.value()),
    getTimecode: () => undefined,
    panel: timecode?.panel,
    onClose: () => timecode?.dispose()
  });
}

/** The timecode for messages being forwarded, when they are one message with a track */
export async function getForwardedMusic(
  managers: ReadingManagers,
  peerIdMids: {[fromPeerId: PeerId]: number[]}
): Promise<ForwardMusic | undefined> {
  const peerIds = Object.keys(peerIdMids ?? {});
  const mids = peerIds.length === 1 && peerIdMids[peerIds[0] as any as PeerId];
  if(mids?.length !== 1) return;
  const message = await managers.appMessagesManager.getMessageByPeer(peerIds[0].toPeerId(), mids[0]) as Message.message;
  const media = message?.media;
  if(!isMusicMedia(media) || media._ !== 'messageMediaPlumaTrack' || !(media.track.duration > 1)) return;

  const {start_ts} = media;
  const timecode = createTimecode(media.track, start_ts, start_ts ?? 0);
  return {
    // * a forward keeps the timecode of its source when it names none: without it the track goes anew
    getMedia: () => start_ts !== undefined && timecode.value() === undefined ? makeMusicMedia(getMusicItem(media)) : undefined,
    getTimecode: timecode.value,
    panel: timecode.panel,
    onClose: timecode.dispose
  };
}
