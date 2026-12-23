/*
 * The clip of a track (task 155 of the server repository) in the place of its cover: from the second
 * the song is at, and the song goes on from the second the clip was left at. The server fetches a clip
 * whole before it gives it, ten or fifteen seconds the first time: the song plays on meanwhile.
 */

import {createEffect, createSignal, on, onCleanup, Show} from 'solid-js';
import {toastNew} from '@components/toast';
import appMediaPlaybackController from '@components/appMediaPlaybackController';
import pause from '@helpers/schedulers/pause';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import {logger} from '@lib/logger';
import rootScope from '@lib/rootScope';
import {toMusicError} from '@components/plumaMusic/errors';
import player, {getFileURL} from '@components/plumaMusic/player';
import type {MusicId, Track} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/player.module.scss';

const log = logger('PLUMA-MUSIC-CLIP');
const PREPARING_PAUSE = 1500;
const PREPARING_LIMIT = 90e3;

export type Clip = {trackId: MusicId, url: string, aspect: number};

/** The clip of the track that plays, once it is asked for. It ends with the player, the track, or the song started again */
export function createClip() {
  const [clip, setClip] = createSignal<Clip>();
  const [waits, setWaits] = createSignal(false);
  const [shown, setShown] = createSignal(false);
  let turn = 0, video: HTMLVideoElement;

  const close = () => {
    ++turn;
    setWaits(false);
    setShown(false);
    setClip();
  };

  const open = async(track: Track) => {
    const wanted = ++turn;
    const isWanted = () => wanted === turn;
    const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
    const until = Date.now() + PREPARING_LIMIT;
    setWaits(true);
    try {
      let doc: Awaited<ReturnType<typeof appPlumaMusicManager.getTrackClip>>;
      while(!doc) {
        try {
          doc = await appPlumaMusicManager.getTrackClip(track.id);
        } catch(err) {
          if(toMusicError(err) !== 'preparing' || Date.now() >= until) throw err;
          await pause(PREPARING_PAUSE);
        }

        if(!isWanted()) return;
      }

      const url = await getFileURL({doc});
      if(isWanted()) setClip({trackId: track.id, url, aspect: doc.w && doc.h ? doc.w / doc.h : 16 / 9});
    } catch(err) {
      if(isWanted()) fail(err);
    }
  };

  const fail = (err: unknown) => {
    log.error('the clip did not open', err);
    close();
    toastNew({langPackKey: toMusicError(err) === 'gone' ? 'Pluma.Music.NoClip' : 'Pluma.Music.ClipUnavailable'});
  };

  /** The song again, from where the clip is */
  const leave = () => {
    if(!shown()) {
      close();
      return;
    }

    const {currentTime, paused} = video;
    close();
    player.seek(Math.min(currentTime, Math.max(0, player.current.duration - 1)));
    if(!paused) player.resume();
  };

  createEffect(on(() => player.current?.id, close, {defer: true}));
  // * played from anywhere else: the bar over a chat, the keys of the keyboard. Only the start of it counts:
  // * the song is paused for the clip a moment before the player says so
  createEffect(on(() => player.state.status, (status) => {
    if(shown() && status === 'playing') close();
  }, {defer: true}));
  onCleanup(() => shown() ? leave() : close());

  const View = () => (
    <Show keyed when={clip()}>
      {({url, aspect}) => (
        <video
          ref={video}
          class={styles.clip}
          classList={{[styles.clipShown]: shown()}}
          style={{'--aspect': aspect}}
          src={url}
          controls
          playsinline
          autoplay
          onLoadedMetadata={() => {
            video.volume = Math.min(1, appMediaPlaybackController.volume);
            video.muted = appMediaPlaybackController.muted;
          }}
          onLoadedData={() => {
            // * the first picture is there: the song hands over at the second it is at
            if(shown()) return;
            if(Number.isFinite(video.duration)) video.currentTime = Math.min(player.time, Math.max(0, video.duration - 1));
            player.pause();
            setWaits(false);
            setShown(true);
          }}
          onEnded={() => player.next()}
          onError={() => fail(video.error)}
        />
      )}
    </Show>
  );

  return {open, leave, waits, shown, View};
}
