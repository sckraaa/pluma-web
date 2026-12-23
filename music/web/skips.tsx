/*
 * Five seconds back or on (the owner's remark 5): two presses on a side of the picture, as in a video,
 * or an arrow key. Presses that follow add up.
 */

import {createSignal, onCleanup, Show} from 'solid-js';
import classNames from '@helpers/string/classNames';
import isTargetAnInput from '@helpers/dom/isTargetAnInput';
import {subscribeOn} from '@helpers/solid/subscribeOn';
import player from '@components/plumaMusic/player';
import styles from '@components/plumaMusic/player.module.scss';

const STEP = 5;
/** The second press of a double one, and each that goes on with it */
const DOUBLE = 300;
const SERIES = 800;

type Skip = {way: -1 | 1, seconds: number, turn: number};

export function createSkips() {
  const [skip, setSkip] = createSignal<Skip>();
  let timer: number, turn = 0;

  const go = (way: -1 | 1) => {
    const {media} = player.state;
    const length = Number.isFinite(media?.duration) ? media.duration : player.current?.duration;
    if(!length) return;
    const before = skip();
    player.seek(Math.max(0, Math.min(length - .5, player.time + way * STEP)));
    setSkip({way, seconds: (before?.way === way ? before.seconds : 0) + STEP, turn: ++turn});
    clearTimeout(timer);
    timer = window.setTimeout(() => setSkip(undefined), SERIES);
  };

  // * one press plays and pauses, and waits for the second that would make it a skip
  let single: number;
  const press = (e: MouseEvent) => {
    const {left, width} = (e.currentTarget as HTMLElement).getBoundingClientRect();
    const way = e.clientX - left < width / 2 ? -1 : 1;
    if(skip()?.way === way) {
      go(way);
    } else if(single) {
      clearTimeout(single);
      single = undefined;
      go(way);
    } else {
      single = window.setTimeout(() => {
        single = undefined;
        player.toggle();
      }, DOUBLE);
    }
  };

  subscribeOn(document)('keydown', (e) => {
    const way = ({ArrowLeft: -1, ArrowRight: 1} as const)[e.key as 'ArrowLeft'];
    if(!way || e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey || e.shiftKey || isTargetAnInput(e.target as HTMLElement)) return;
    e.preventDefault();
    go(way);
  });

  onCleanup(() => {
    clearTimeout(timer);
    clearTimeout(single);
  });
  return {skip, press};
}

/** What a skip looks like over the picture: a wave from its side, three arrows and how much it is by now */
export function SkipFlash(props: {skip: Skip | undefined}) {
  return (
    <Show keyed when={props.skip?.way}>
      {(way) => (
        <div class={classNames(styles.flash, way < 0 && styles.flashBack)} dir="ltr" aria-hidden="true">
          <Show keyed when={props.skip?.turn}><div class={styles.flashWave} /></Show>
          <div class={styles.flashText}>
            <div class={styles.flashArrows}><i /><i /><i /></div>
            {way < 0 ? '−' : '+'}{props.skip?.seconds}
          </div>
        </div>
      )}
    </Show>
  );
}
