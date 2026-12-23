import {For, JSX, Show} from 'solid-js';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import {IconTsx} from '@components/iconTsx';
import {PreloaderTsx} from '@components/putPreloader';
import Row from '@components/rowTsx';
import I18n, {i18n, LangPackKey} from '@lib/langPack';
import classNames from '@helpers/string/classNames';
import toHHMMSS from '@helpers/string/toHHMMSS';
import {ArtistCard} from '@components/plumaMusic/cards';
import {DownloadMark, Heart} from '@components/plumaMusic/controls';
import Cover from '@components/plumaMusic/cover';
import {downloadOf, toggleDownload} from '@components/plumaMusic/downloaded';
import Marquee from '@components/plumaMusic/marquee';
import {getTrackMenu} from '@components/plumaMusic/menus';
import {Colors, getColorsOf} from '@components/plumaMusic/palette';
import player from '@components/plumaMusic/player';
import type {PlayOptions} from '@components/plumaMusic/playerCore';
import {TAB_INDEX, useMusicNavigation} from '@components/plumaMusic/screen';
import {isWide} from '@components/plumaMusic/shell';
import type {Artist, DownloadStatus, Track} from '@components/plumaMusic/types';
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

const DOWNLOAD_KEYS: Record<DownloadStatus['state'], LangPackKey> = {
  waiting: 'Pluma.Music.DownloadWaiting',
  loading: 'Pluma.Music.Downloading',
  done: 'Pluma.Music.Downloaded',
  failed: 'Pluma.Music.DownloadFailed'
};

/** The names of the columns over a list of tracks, in a wide window */
export function TrackHead(props: {noCover?: boolean, noAlbum?: boolean}) {
  return (
    <div class={classNames(styles.trackHead, props.noCover && styles.trackHeadBare)} aria-hidden="true">
      <span class={styles.colNumber}>№</span>
      <span class={styles.trackHeadTitle}>{i18n('Pluma.Music.ColumnTitle')}</span>
      <Show when={!props.noAlbum}><span class={styles.colAlbum}>{i18n('Pluma.Music.Album')}</span></Show>
      <span class={styles.colTime}>{i18n('Pluma.Music.ColumnDuration')}</span>
    </div>
  );
}

/** A track of a list. A press plays the list from it; on the current track it pauses and goes on. */
export function TrackRow(props: {
  track: Track,
  tracks: Track[],
  index: number,
  playOptions?: PlayOptions,
  /** On the page of an album: no column for it */
  noAlbum?: boolean,
  /** In a shelf, which is narrow in any window */
  compact?: boolean,
  /** Its place, in a chart or on an album */
  place?: number,
  noCover?: boolean,
  /** In place of the performer; empty where the page has said it. The album has a column of its own in a wide window */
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
  const download = () => downloadOf(props.track.id);
  const downloadText = () => I18n.format(
    download()?.error === 'space' ? 'Pluma.Music.DownloadNoSpace' :
    download()?.error === 'limit' ? 'Pluma.Music.DownloadLimit' :
    DOWNLOAD_KEYS[download()?.state] ?? 'Pluma.Music.Download', true);
  let openMenu: (e: MouseEvent) => void;

  return (
    <Row
      ref={(el: HTMLElement) => props.ref?.(el)}
      style={props.style}
      class={classNames(styles.row, styles.trackRow, !props.compact && styles.trackWide, isCurrent() && styles.rowCurrent, !canPlay() && styles.rowGone)}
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
        <Show when={isCurrent()} fallback={<span class={styles.rowTitleText} dir="auto">{props.track.title}</span>}>
          <Marquee class={styles.rowTitleText} text={props.track.title} />
        </Show>
        <Show when={props.track.pFlags.explicit}><ExplicitBadge /></Show>
      </Row.Title>
      <Row.Subtitle class={classNames(styles.rowTitleText, canPlay() && props.subtitle === props.track.album && styles.trackSubtitle)}>
        <Show when={canPlay()} fallback={i18n('Pluma.Music.TrackUnavailable')}>
          {props.subtitle ?? props.track.performer}
        </Show>
      </Row.Subtitle>
      <Row.RightContent class={styles.rowRight}>
        {/* the columns of a wide window */}
        <Show when={!props.compact}>
          <Show when={!props.noCover}><span class={styles.colNumber}>{props.index + 1}</span></Show>
          <Show when={!props.noAlbum}><span class={styles.colAlbum} dir="auto">{props.track.album}</span></Show>
          <span class={styles.colTime}>{props.track.duration ? toHHMMSS(props.track.duration) : ''}</span>
        </Show>
        <Show when={!props.handle} fallback={props.handle}>
          <Show when={download()}>
            <button
              type="button"
              class={classNames(styles.rowDownload, download().state === 'done' && styles.rowDownloaded)}
              tabIndex={download().state === 'failed' ? TAB_INDEX : -1}
              disabled={download().state !== 'failed'}
              title={downloadText()}
              aria-label={downloadText()}
              onClick={(e) => {
                e.stopPropagation();
                toggleDownload(props.track);
              }}
            >
              <DownloadMark status={download()} />
            </button>
          </Show>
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

/** All of a list of artists: rows, or circles where there is room for them */
export function Artists(props: {list: Artist[], onUse?: () => void}) {
  return (
    <Show
      when={isWide()}
      fallback={<For each={props.list}>{(artist) => <ArtistRow artist={artist} onClick={props.onUse} />}</For>}
    >
      <div class={styles.grid}>
        <For each={props.list}>{(artist, index) => <ArtistCard artist={artist} place={index()} wide onClick={props.onUse} />}</For>
      </div>
    </Show>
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
