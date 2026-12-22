/*
 * Trying a moment of a track before it is sent (task 152 of the server repository): while the line of
 * the timecode moves, the track the user listens to is rewound; any other one plays from that place,
 * and what played before is remembered and comes back, at its place, once the window is closed, sent
 * or not. The server hears nothing of what is tried.
 */

import {createSignal} from 'solid-js';
import type {Message} from '@layer';
import type {MyDocument} from '@appManagers/appDocsManager';
import setCurrentTime from '@helpers/dom/setCurrentTime';
import type {MusicError} from '@components/plumaMusic/errors';
import {toMusicError} from '@components/plumaMusic/errors';
import {nextMusicMid} from '@components/plumaMusic/message';
import type {MusicPlayer, TrackFile} from '@components/plumaMusic/playerCore';
import type {Track} from '@components/plumaMusic/types';

/** A line that is dragged asks for a place many times a second; the sound follows this often */
const SEEK_EVERY = 150;

export type PreviewDeps = {
  player: Pick<MusicPlayer, 'isCurrent' | 'seek' | 'resume' | 'state' | 'waitForFile'>,
  createMedia: () => HTMLMediaElement,
  createMessage: (doc: MyDocument, mid: number) => Promise<Message.message>,
  /** The address the document plays from, once it is there */
  getURL: (file: TrackFile) => Promise<string>,
  /** Takes the turn of the app's player, and gives back what returns it to what played (setSingleMedia) */
  takeTurn: (media: HTMLMediaElement, message: Message.message) => () => void,
  /** Follows the clip or the volume the app plays with */
  prepare: (media: HTMLMediaElement) => void,
  notify: (error: MusicError) => void,
  log: (...args: any[]) => void
};

export function createPreview(track: Track, deps: PreviewDeps) {
  const {player} = deps;
  const [waits, setWaits] = createSignal(false);
  let media: HTMLMediaElement, giveBack: () => void, starting: Promise<void>;
  let wanted = 0, ended = false, timer: number;

  const start = async() => {
    setWaits(true);
    try {
      const file = await player.waitForFile(track, () => !ended);
      if(!file || ended) return;
      const [url, message] = await Promise.all([deps.getURL(file), deps.createMessage(file.doc, nextMusicMid())]);
      if(ended) return;
      const wasPreparing = player.state.status === 'preparing';
      media = deps.createMedia();
      const returnTurn = deps.takeTurn(media, message);
      giveBack = () => {
        returnTurn();
        // * a track that was still awaited waits on
        if(wasPreparing) player.resume();
      };
      deps.prepare(media);
      media.src = url;
      apply();
    } catch(err) {
      if(ended) return;
      deps.log('the moment did not play', err);
      deps.notify(toMusicError(err));
    } finally {
      setWaits(false);
      starting = undefined;
    }
  };

  const apply = () => {
    timer = undefined;
    if(ended) return;
    if(!media && player.isCurrent(track.id)) {
      player.seek(wanted);
      player.resume();
    } else if(media) {
      setCurrentTime(media, wanted);
      media.play().catch((err) => deps.log('the moment did not play', err));
    } else {
      starting ??= start();
    }
  };

  return {
    /** The track is being fetched for the first time */
    waits,
    seek: (time: number) => {
      wanted = time;
      timer ??= window.setTimeout(apply, media || player.isCurrent(track.id) ? SEEK_EVERY : 0);
    },
    end: () => {
      if(ended) return;
      ended = true;
      clearTimeout(timer);
      if(!media) return;
      media.pause();
      giveBack();
      media.removeAttribute('src');
      media.load();
    }
  };
}

export type Preview = ReturnType<typeof createPreview>;
