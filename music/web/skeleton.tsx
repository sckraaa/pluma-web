/*
 * What stands where a page is about to be: shapes of its size, so that nothing moves when it comes.
 * One that comes at once shows none of them (skeleton.module.scss waits a moment).
 */

import {For} from 'solid-js';
import classNames from '@helpers/string/classNames';
import {i18n} from '@lib/langPack';
import styles from '@components/plumaMusic/skeleton.module.scss';

const times = (count: number) => Array.from({length: count}, (_, i) => i);
/** Names are not all of a length */
const WIDTHS = [62, 44, 71, 53, 38, 66];

const Line = (props: {index: number, class?: string}) => (
  <div class={classNames(styles.line, props.class)} style={{width: WIDTHS[props.index % WIDTHS.length] + '%'}} />
);

/** Rows of tracks */
export function SkeletonRows(props: {count?: number}) {
  return (
    <div class={styles.skeleton} role="status">
      <span class={styles.name}>{i18n('Loading')}</span>
      <For each={times(props.count ?? 8)}>{(index) => (
        <div class={styles.row}>
          <div class={styles.cover} />
          <div class={styles.names}><Line index={index} /><Line index={index + 3} class={styles.small} /></div>
        </div>
      )}</For>
    </div>
  );
}

/** Shelves of cards */
export function SkeletonShelves(props: {count?: number}) {
  return (
    <div class={styles.skeleton} role="status">
      <span class={styles.name}>{i18n('Loading')}</span>
      <For each={times(props.count ?? 3)}>{(shelf) => (
        <div class={styles.shelf}>
          <div class={styles.title} />
          <div class={styles.cards}>
            <For each={times(6)}>{(index) => (
              <div class={styles.card}><div class={styles.picture} /><Line index={shelf + index} /></div>
            )}</For>
          </div>
        </div>
      )}</For>
    </div>
  );
}
