/*
 * The timecode of a track being sent (task 152 of the server repository): a check, the time as a
 * chip and, opened by it, the line of the player, which is heard while it moves.
 */

import {createSignal, onCleanup, Show} from 'solid-js';
import {IconTsx} from '@components/iconTsx';
import {PreloaderTsx} from '@components/putPreloader';
import classNames from '@helpers/string/classNames';
import {HeightTransition} from '@helpers/solid/heightTransition';
import toHHMMSS from '@helpers/string/toHHMMSS';
import I18n, {i18n} from '@lib/langPack';
import {startPreview} from '@components/plumaMusic/player';
import type {Preview} from '@components/plumaMusic/preview';
import {TAB_INDEX} from '@components/plumaMusic/screen';
import Slider from '@components/plumaMusic/slider';
import type {Track} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/share.module.scss';

/** The line with the chosen moment under its start and the length of the track under its end */
export function TimecodeLine(props: {track: Track, value: number, preview: Preview, onChange: (value: number) => void}) {
  // * the server drops a timecode that is not before the end
  const last = () => Math.max(0, props.track.duration - 1);
  const set = (value: number) => {
    const second = Math.round(value);
    if(second === props.value) return;
    props.onChange(second);
    props.preview.seek(second);
  };

  return (
    <div class={styles.timecodeLine}>
      <Slider
        value={props.value}
        max={last()}
        label={I18n.format('Pluma.Music.SendFromMoment', true)}
        valueText={toHHMMSS(props.value)}
        onInput={set}
        onChange={set}
      />
      <div class={styles.times}>
        <span class={styles.chosen}>{toHHMMSS(props.value)}</span>
        <Show when={props.preview.waits()}><PreloaderTsx class={styles.waits} /></Show>
        <span>{toHHMMSS(props.track.duration)}</span>
      </div>
    </div>
  );
}

/**
 * "Start at 1:12": off, the track goes whole. `suggested` is where the line starts: the place that
 * plays now, or the timecode the track came with.
 */
export function TimecodeOption(props: {
  track: Track,
  value: number | undefined,
  suggested: number,
  onChange: (value: number | undefined) => void,
  class?: string
}) {
  const preview = startPreview(props.track);
  onCleanup(preview.end);
  const [open, setOpen] = createSignal(false);
  /** What the line stands on while the option is off */
  const [last, setLast] = createSignal(Math.min(Math.floor(props.suggested), Math.max(0, props.track.duration - 1)));
  const shown = () => props.value ?? last();
  const toggle = (on: boolean) => {
    if(!on) {
      setLast(shown());
      setOpen(false);
    }

    props.onChange(on ? shown() : undefined);
  };

  return (
    <div class={classNames(styles.timecode, props.class)}>
      <div class={styles.option}>
        <button
          type="button"
          class={styles.check}
          tabIndex={TAB_INDEX}
          role="checkbox"
          aria-checked={props.value !== undefined}
          onClick={() => toggle(props.value === undefined)}
        >
          <span class={classNames(styles.mark, props.value !== undefined && styles.markOn)}><IconTsx icon="check1" /></span>
          {i18n('Pluma.Music.StartAt')}
        </button>
        <button
          type="button"
          class={styles.chip}
          tabIndex={TAB_INDEX}
          aria-expanded={open()}
          aria-label={I18n.format('Pluma.Music.SendFromMoment', true) + ', ' + toHHMMSS(shown())}
          onClick={() => {
            if(props.value === undefined) props.onChange(shown());
            setOpen(!open());
          }}
        >
          {toHHMMSS(shown())}
          <IconTsx icon="down" class={classNames(styles.chevron, open() && styles.chevronUp)} />
        </button>
      </div>
      <HeightTransition>
        <Show when={open()}>
          <div>
            <TimecodeLine track={props.track} value={shown()} preview={preview} onChange={props.onChange} />
          </div>
        </Show>
      </HeightTransition>
    </div>
  );
}
