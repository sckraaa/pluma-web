import {JSX, Match, Switch} from 'solid-js';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import ripple from '@components/ripple';
import {IconTsx} from '@components/iconTsx';
import {toastNew} from '@components/toast';
import classNames from '@helpers/string/classNames';
import I18n, {i18n, LangPackKey} from '@lib/langPack';
import {downloadOf, downloadOfList, removeDownloadedList, startDownload} from '@components/plumaMusic/downloaded';
import {isSaved, toggleSaved} from '@components/plumaMusic/library';
import player from '@components/plumaMusic/player';
import {TAB_INDEX} from '@components/plumaMusic/screen';
import type {DownloadedPart, DownloadStatus, SavedItem, Track} from '@components/plumaMusic/types';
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

/** The mark of a download: an arrow, a ring that fills, a tick */
export function DownloadMark(props: {status: DownloadStatus | undefined}) {
  return (
    <Switch fallback={<IconTsx icon="download" />}>
      <Match when={props.status?.state === 'done'}><IconTsx icon="checkround_filled" /></Match>
      <Match when={props.status?.state === 'failed'}><IconTsx icon="exclamation_circle" /></Match>
      <Match when={props.status}><Ring progress={props.status.progress ?? 0} /></Match>
    </Switch>
  );
}

function Ring(props: {progress: number}) {
  const length = 2 * Math.PI * 8;
  return (
    <svg viewBox="0 0 20 20" class={styles.ring} aria-hidden="true">
      <circle cx="10" cy="10" r="8" class={styles.ringTrack} />
      <circle
        cx="10"
        cy="10"
        r="8"
        class={styles.ringFill}
        stroke-dasharray={'' + length}
        // * a little of it from the start: a track in the queue is on its way too
        stroke-dashoffset={'' + length * (1 - Math.max(.06, props.progress))}
      />
    </svg>
  );
}

/** Keeps a whole list in this browser, or takes it off */
export function DownloadListButton(props: {tracks: Track[], part: DownloadedPart, more?: () => Promise<Track[]>, class?: string}) {
  const state = () => props.more ? 'none' : downloadOfList(props.tracks);
  const progress = () => {
    const done = props.tracks.filter(({id}) => downloadOf(id)?.state === 'done').length;
    return done / Math.max(1, props.tracks.length);
  };
  const onClick = async() => {
    if(state() !== 'none') {
      removeDownloadedList(props.part);
      return;
    }

    try {
      const rest = await props.more?.() ?? [];
      await startDownload([...props.tracks, ...rest].filter(player.canPlay), props.part);
    } catch(err) {
      toastNew({langPackKey: 'Pluma.Music.LoadFailed'});
    }
  };
  return (
    <ButtonIconTsx
      class={classNames(styles.heart, state() === 'done' && styles.heartOn, props.class)}
      tabIndex={TAB_INDEX}
      disabled={!props.tracks.length}
      aria-label={I18n.format(state() === 'none' ? 'Pluma.Music.Download' : 'Pluma.Music.RemoveDownload', true)}
      title={I18n.format(state() === 'none' ? 'Pluma.Music.Download' : 'Pluma.Music.RemoveDownload', true)}
      onClick={onClick}
    >
      <DownloadMark status={state() === 'none' ? undefined : {state: state() as 'loading' | 'done', progress: progress()}} />
    </ButtonIconTsx>
  );
}
