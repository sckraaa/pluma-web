import {JSX, Show} from 'solid-js';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import {IconTsx} from '@components/iconTsx';
import {PreloaderTsx} from '@components/putPreloader';
import Row from '@components/rowTsx';
import I18n, {i18n} from '@lib/langPack';
import classNames from '@helpers/string/classNames';
import {Heart} from '@components/plumaMusic/controls';
import Cover from '@components/plumaMusic/cover';
import {getTrackMenu} from '@components/plumaMusic/menus';
import {Colors, getColorsOf} from '@components/plumaMusic/palette';
import player from '@components/plumaMusic/player';
import type {PlayOptions} from '@components/plumaMusic/playerCore';
import {TAB_INDEX, useMusicNavigation} from '@components/plumaMusic/screen';
import type {Artist, Track} from '@components/plumaMusic/types';
import type {Photo} from '@layer';
import styles from '@components/plumaMusic/music.module.scss';

/** The mark over a cover: the track plays, waits for its file or is paused */
function PlayingMark() {
  const waits = () => player.state.status === 'preparing' || player.state.buffering;
  return (
    <div class={styles.mark}>
      <Show
        when={waits()}
        fallback={
          <IconTsx icon="music_filled" class={classNames(styles.markIcon, player.state.status === 'playing' && styles.markPlaying)} />
        }
      >
        <PreloaderTsx class={styles.markPreloader} />
      </Show>
    </div>
  );
}

function ExplicitBadge() {
  return <span class={styles.explicit} role="img" aria-label={I18n.format('Pluma.Music.Explicit', true)}>E</span>;
}

/** A track of a list. A press plays the list from it; on the current track it pauses and goes on. */
export function TrackRow(props: {
  track: Track,
  tracks: Track[],
  index: number,
  playOptions?: PlayOptions,
  /** Its place, in a chart or on an album */
  place?: number,
  noCover?: boolean,
  /** In place of the performer; empty where the page has said it */
  subtitle?: string,
  onRemove?: () => void,
  onPlay?: () => void,
  /** In place of the heart and the menu: the handle of a list being put in order */
  handle?: JSX.Element,
  ref?: (el: HTMLElement) => void,
  style?: JSX.CSSProperties
}) {
  const navigation = useMusicNavigation();
  const isCurrent = () => player.isCurrent(props.track.id);
  const canPlay = () => player.canPlay(props.track);
  let openMenu: (e: MouseEvent) => void;

  return (
    <Row
      ref={(el: HTMLElement) => props.ref?.(el)}
      style={props.style}
      class={classNames(styles.row, styles.trackRow, isCurrent() && styles.rowCurrent, !canPlay() && styles.rowGone)}
      aria-disabled={!canPlay() || undefined}
      clickable={!props.handle && (() => {
        if(isCurrent()) {
          player.toggle();
          return;
        }

        props.onPlay?.();
        player.play(props.tracks, props.index, props.playOptions);
      })}
      contextMenu={props.handle ? undefined : {buttons: getTrackMenu(props.track, navigation, {onRemove: props.onRemove})}}
      openContextMenuRef={(open) => openMenu = open as typeof openMenu}
    >
      <Row.Media class={classNames(styles.rowMedia, props.noCover && styles.rowPlace)}>
        <Show when={!props.noCover} fallback={isCurrent() ? <PlayingMark /> : props.place}>
          <Cover photo={props.track.cover} colors={getColorsOf(props.track.id)} size={48} />
          <Show when={isCurrent()}><PlayingMark /></Show>
        </Show>
      </Row.Media>
      <Row.Title class={styles.rowTitle}>
        <Show when={props.place && !props.noCover}><span class={styles.place}>{props.place}</span></Show>
        <span class={styles.rowTitleText} dir="auto">{props.track.title}</span>
        <Show when={props.track.pFlags.explicit}><ExplicitBadge /></Show>
      </Row.Title>
      <Row.Subtitle class={styles.rowTitleText}>
        <Show when={canPlay()} fallback={i18n('Pluma.Music.TrackUnavailable')}>
          {props.subtitle ?? props.track.performer}
        </Show>
      </Row.Subtitle>
      <Row.RightContent class={styles.rowRight}>
        <Show when={!props.handle} fallback={props.handle}>
          <Heart item={{kind: 'track', item: props.track}} />
          <ButtonIconTsx
            icon="more"
            class={styles.more}
            tabIndex={TAB_INDEX}
            aria-haspopup="menu"
            aria-label={I18n.format('MultiAccount.More', true)}
            onClick={(e) => {
              e.stopPropagation();
              openMenu?.(e);
            }}
          />
        </Show>
      </Row.RightContent>
    </Row>
  );
}

/** An artist, an album or a playlist in a list: it opens its page */
export function EntityRow(props: {
  title: string,
  subtitle?: JSX.Element,
  photo?: Photo,
  colors: Colors,
  icon?: Icon,
  circle?: boolean,
  onClick: () => void
}) {
  return (
    <Row class={styles.row} clickable={() => props.onClick()}>
      <Row.Media class={styles.rowMedia}>
        <Cover photo={props.photo} colors={props.colors} size={48} icon={props.icon} circle={props.circle} />
      </Row.Media>
      <Row.Title class={styles.rowTitle}><span class={styles.rowTitleText} dir="auto">{props.title}</span></Row.Title>
      <Show when={props.subtitle}><Row.Subtitle class={styles.rowTitleText}>{props.subtitle}</Row.Subtitle></Show>
      <Row.RightContent class={styles.rowRight}><IconTsx icon="next" class={styles.chevron} /></Row.RightContent>
    </Row>
  );
}

export function ArtistRow(props: {artist: Artist, onClick?: () => void}) {
  const navigation = useMusicNavigation();
  return (
    <EntityRow
      title={props.artist.name}
      subtitle={i18n('Pluma.Music.Artist')}
      photo={props.artist.photo}
      colors={getColorsOf(props.artist.id)}
      icon="person_filled"
      circle
      onClick={() => {
        props.onClick?.();
        navigation.openArtist(props.artist);
      }}
    />
  );
}
