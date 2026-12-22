import {JSX} from 'solid-js';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import ripple from '@components/ripple';
import {IconTsx} from '@components/iconTsx';
import classNames from '@helpers/string/classNames';
import I18n, {i18n, LangPackKey} from '@lib/langPack';
import {isSaved, toggleSaved} from '@components/plumaMusic/library';
import player from '@components/plumaMusic/player';
import {TAB_INDEX} from '@components/plumaMusic/screen';
import type {SavedItem, Track} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/music.module.scss';

/** The heart of a track, an album or an artist */
export function Heart(props: {item: SavedItem, class?: string}) {
  const saved = () => isSaved(props.item);
  return (
    <ButtonIconTsx
      class={classNames(styles.heart, saved() && styles.heartOn, props.class)}
      tabIndex={TAB_INDEX}
      aria-pressed={saved()}
      aria-label={I18n.format(saved() ? 'Pluma.Music.RemoveFromLibrary' : 'Pluma.Music.AddToLibrary', true)}
      onClick={(e) => {
        e.stopPropagation();
        toggleSaved(props.item);
      }}
    >
      <IconTsx icon={saved() ? 'reactions_filled' : 'reactions'} />
    </ButtonIconTsx>
  );
}

function WideButton(props: {icon: Icon, text: LangPackKey, disabled?: boolean, onClick: () => void}): JSX.Element {
  const button = (
    <button
      type="button"
      class={classNames(styles.wideButton, 'rp')}
      tabIndex={TAB_INDEX}
      disabled={props.disabled}
      onClick={() => props.onClick()}
    >
      <IconTsx icon={props.icon} />
      {i18n(props.text)}
    </button>
  );
  ripple(button as HTMLElement);
  return button;
}

/** The two equal buttons over a list of tracks */
export function PlayButtons(props: {tracks: Track[], more?: () => Promise<Track[]>}) {
  const play = (shuffled: boolean) => player.playAll(props.tracks, {shuffled, more: props.more});
  return (
    <div class={styles.wideButtons}>
      <WideButton icon="play_filled" text="Pluma.Music.Listen" disabled={!props.tracks.length} onClick={() => play(false)} />
      <WideButton icon="shuffle" text="Pluma.Music.Shuffle" disabled={!props.tracks.length} onClick={() => play(true)} />
    </div>
  );
}
