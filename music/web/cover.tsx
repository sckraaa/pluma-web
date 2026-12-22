import {Show} from 'solid-js';
import {unwrap} from 'solid-js/store';
import type {Photo} from '@layer';
import choosePhotoSize from '@appManagers/utils/photos/choosePhotoSize';
import {IconTsx} from '@components/iconTsx';
import type LazyLoadQueue from '@components/lazyLoadQueue';
import PhotoTsx from '@components/wrappers/photoTsx';
import classNames from '@helpers/string/classNames';
import {useLazyLoadQueue} from '@components/plumaMusic/screen';
import type {Colors} from '@components/plumaMusic/palette';
import styles from '@components/plumaMusic/music.module.scss';

/**
 * The picture of a track, an album, an artist or a playlist; while there is none, a gradient with
 * its name or a symbol. The name beside it says what it is, so it is hidden from screen readers.
 */
export default function Cover(props: {
  photo?: Photo,
  colors: Colors,
  /** Its side on the screen, in CSS pixels, to choose a size of the picture by */
  size: number,
  title?: string,
  icon?: Icon,
  circle?: boolean,
  class?: string,
  /** The queue of a place outside the section's tabs */
  lazyLoadQueue?: LazyLoadQueue
}) {
  const lazyLoadQueue = props.lazyLoadQueue ?? useLazyLoadQueue();
  // * one of the queue is a proxy of its store, and what loads it takes the picture itself
  const photo = () => props.photo?._ === 'photo' ? unwrap(props.photo) : undefined;
  return (
    <div
      class={classNames(styles.cover, props.circle && styles.coverCircle, props.class)}
      style={{'--cover-from': props.colors[0], '--cover-to': props.colors[1], '--cover-light': props.colors[2]}}
      aria-hidden="true"
    >
      <Show
        when={photo()}
        fallback={
          <Show
            when={props.title}
            fallback={<IconTsx icon={props.icon ?? 'note_filled'} class={styles.coverIcon} />}
          >
            <div class={styles.coverTitle} dir="auto">{props.title}</div>
          </Show>
        }
      >
        <PhotoTsx
          class={styles.coverPhoto}
          photo={photo()}
          boxWidth={0}
          boxHeight={0}
          size={choosePhotoSize(photo(), props.size, props.size)}
          withoutPreloader
          noBlur
          lazyLoadQueue={lazyLoadQueue}
        />
      </Show>
    </div>
  );
}
