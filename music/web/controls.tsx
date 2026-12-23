import {createSignal, JSX, Match, Switch} from 'solid-js';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import ripple from '@components/ripple';
import {IconTsx} from '@components/iconTsx';
import {toastNew} from '@components/toast';
import classNames from '@helpers/string/classNames';
import I18n, {i18n, LangPackKey} from '@lib/langPack';
import {
  confirmDownload, confirmRemoval, createListState, removeDownloadedList, startDownload, stopDownloadedList
} from '@components/plumaMusic/downloaded';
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

/**
 * Keeps a whole list in this browser. On its way it is stopped, with what has come left here; pressed
 * again it goes on, and one that is here in full is taken off.
 */
export function DownloadListButton(props: {tracks: Track[], part: DownloadedPart, more?: () => Promise<Track[]>, class?: string}) {
  const kept = createListState(() => props.part);
  const [isAsking, setIsAsking] = createSignal(false);
  const state = () => {
    const list = kept();
    if(isAsking() || list?.waiting) return 'loading';
    return list && !list.isStopped && list.done && list.done === list.total ? 'done' : 'none';
  };
  const progress = () => (kept()?.done ?? 0) / Math.max(1, kept()?.total ?? 0);
  const text = (): LangPackKey => {
    switch(state()) {
      case 'loading': return 'Cancel';
      case 'done': return 'Pluma.Music.RemoveDownload';
      default: return 'Pluma.Music.DownloadAll';
    }
  };

  const download = async() => {
    setIsAsking(true);
    try {
      const rest = await props.more?.() ?? [];
      const known = new Set(props.tracks.map(({id}) => id));
      const tracks = [...props.tracks, ...rest.filter(({id}) => !known.has(id))].filter(player.canPlay);
      if(await confirmDownload(tracks)) await startDownload(tracks, props.part);
    } catch(err) {
      toastNew({langPackKey: 'Pluma.Music.LoadFailed'});
    } finally {
      setIsAsking(false);
    }
  };
  const onClick = async() => {
    if(isAsking()) return;
    switch(state()) {
      case 'loading':
        stopDownloadedList(props.part);
        break;
      case 'done':
        if(await confirmRemoval(kept())) removeDownloadedList(props.part);
        break;
      default:
        download();
    }
  };
  return (
    <ButtonIconTsx
      class={classNames(styles.heart, state() === 'done' && styles.heartOn, props.class)}
      tabIndex={TAB_INDEX}
      disabled={!props.tracks.length}
      aria-label={I18n.format(text(), true)}
      title={I18n.format(text(), true)}
      onClick={onClick}
    >
      <DownloadMark status={state() === 'none' ? undefined : {state: state() as 'loading' | 'done', progress: progress()}} />
    </ButtonIconTsx>
  );
}
