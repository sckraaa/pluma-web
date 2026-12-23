/*
 * The full player (task 149 of the server repository): the picture, the line, the buttons, the words
 * and the queue, over the queue of player.ts. The whole window, with the queue beside the picture where
 * there is room, a window of its own between that and a phone.
 */

import {createEffect, createMemo, createSignal, JSX, onCleanup, Show, untrack, useContext} from 'solid-js';
import appMediaPlaybackController from '@components/appMediaPlaybackController';
import appNavigationController, {NavigationItem} from '@components/appNavigationController';
import {createPlayPauseIcon} from '@components/audioAnimatedIcon';
import type {ButtonMenuItemOptionsVerifiable} from '@components/buttonMenu';
import ButtonMenuToggle from '@components/buttonMenuToggle';
import {IconTsx} from '@components/iconTsx';
import PopupElement, {createPopup, PopupContext} from '@components/popups/indexTsx';
import {PreloaderTsx} from '@components/putPreloader';
import ListenerSetter from '@helpers/listenerSetter';
import {subscribeOn} from '@helpers/solid/subscribeOn';
import classNames from '@helpers/string/classNames';
import toHHMMSS from '@helpers/string/toHHMMSS';
import I18n, {i18n, LangPackKey} from '@lib/langPack';
import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';
import {openPlayingSource} from '@components/plumaMusic/chatPlay';
import {isFileTrack} from '@components/plumaMusic/chatQueue';
import {createClip} from '@components/plumaMusic/clip';
import {DownloadMark, Heart} from '@components/plumaMusic/controls';
import Cover from '@components/plumaMusic/cover';
import {downloadOf, toggleDownload} from '@components/plumaMusic/downloaded';
import {useLibraryIds} from '@components/plumaMusic/library';
import Lyrics from '@components/plumaMusic/lyricsView';
import Marquee from '@components/plumaMusic/marquee';
import {getTrackMenu} from '@components/plumaMusic/menus';
import {getColorsOf} from '@components/plumaMusic/palette';
import player from '@components/plumaMusic/player';
import Queue from '@components/plumaMusic/queueView';
import {PlayerNavigation, TAB_INDEX} from '@components/plumaMusic/screen';
import {isWide} from '@components/plumaMusic/shell';
import {shareMusic} from '@components/plumaMusic/share';
import {createSkips, SkipFlash} from '@components/plumaMusic/skips';
import Slider from '@components/plumaMusic/slider';
import {createPlayerTime} from '@components/plumaMusic/time';
import styles from '@components/plumaMusic/player.module.scss';

type Pane = 'cover' | 'lyrics' | 'queue';

let isOpened = false;

/** Opens the full player over whatever is on the screen, the whole of a wide window; closed with the queue */
export default function openPlayer(pane?: Pane) {
  if(isOpened || !player.current) return;
  isOpened = true;
  createPopup(() => {
    const [shown, setShown] = createSignal(true);
    createEffect(() => !player.current && setShown(false));
    onCleanup(() => isOpened = false);
    return (
      <PopupElement class={styles.popup} containerClass={styles.window} closable show={shown()} onClose={() => isOpened = false}>
        <Show when={player.current}><FullPlayer pane={pane} /></Show>
      </PopupElement>
    );
  });
}

/** Sends what plays to a chat: a track with the moment it is at, an audio file as the message it is */
export function shareCurrent() {
  const {current, currentEntry} = player;
  if(!current) return;
  if(isFileTrack(current)) {
    const {peerId, mid} = currentEntry.source;
    hotReloadGuard.showForwardPopup({[peerId]: [mid]});
  } else {
    shareMusic({kind: 'track', item: current}, player.time);
  }
}

function RoundButton(props: {icon: Icon, label: LangPackKey, class?: string, onClick: () => void}) {
  return (
    <button
      type="button"
      class={classNames(styles.round, props.class)}
      tabIndex={TAB_INDEX}
      aria-label={I18n.format(props.label, true)}
      title={I18n.format(props.label, true)}
      onClick={() => props.onClick()}
    >
      <IconTsx icon={props.icon} />
    </button>
  );
}

function FullPlayer(props: {pane?: Pane}) {
  const popup = useContext(PopupContext);
  useLibraryIds();
  // * a wide window has room for the queue beside the picture, and shows it from the start
  const [chosen, setPane] = createSignal<Pane>(props.pane);
  const pane = () => chosen() ?? (isWide() ? 'queue' : 'cover');
  const toggle = (name: Pane) => setPane(pane() === name ? 'cover' : name);
  const track = () => player.current;
  const isFile = () => isFileTrack(track());
  const {state} = player;
  const clip = createClip();
  const skips = createSkips();

  // * Back and Escape leave the words or the queue first, and then the player
  createEffect(() => {
    if(!chosen() || chosen() === 'cover' || pane() === (isWide() ? 'queue' : 'cover')) return;
    const item: NavigationItem = {type: 'popup', onPop: () => void setPane(undefined)};
    appNavigationController.pushItem(item);
    onCleanup(() => appNavigationController.removeItem(item));
  });

  const showClip = () => {
    if(clip.shown() || clip.waits()) {
      clip.leave();
      return;
    }

    // * a narrow window has the picture's place under the words or the queue
    if(pane() !== 'cover' && !isWide()) setPane('cover');
    clip.open(track());
  };

  const openInSection = (target: Parameters<typeof hotReloadGuard.appSidebarLeft.openMusic>[0]) => {
    popup.hide();
    hotReloadGuard.appSidebarLeft.openMusic(target);
  };
  const navigation: PlayerNavigation = {
    openAlbum: (item) => openInSection({kind: 'album', item}),
    openArtist: (item) => openInSection({kind: 'artist', item})
  };

  return (
    <div class={classNames(styles.player, pane() !== 'cover' && styles.withPane)}>
      <Backdrop />
      <div class={styles.top}>
        <RoundButton icon="down" label="Close" onClick={() => popup.hide()} />
        <RoundButton icon="forward_filled" label="Forward" onClick={shareCurrent} />
      </div>
      <Show when={pane() === 'cover' || isWide()}>
        <div class={styles.art}>
          <button
            type="button"
            class={classNames(styles.artwork, clip.shown() && styles.artworkHidden, state.status !== 'playing' && styles.artworkPaused)}
            tabIndex={-1}
            aria-hidden="true"
            onClick={skips.press}
          >
            <Cover photo={track().cover} colors={getColorsOf(track().id)} size={400} title={track().title} />
            <SkipFlash skip={skips.skip()} />
          </button>
          <clip.View />
        </div>
      </Show>
      <div class={styles.names}>
        <Show when={pane() !== 'cover' && !isWide()}>
          <button type="button" class={styles.small} tabIndex={TAB_INDEX} aria-label={I18n.format('AccDescr.Back', true)} onClick={() => setPane('cover')}>
            <Cover photo={track().cover} colors={getColorsOf(track().id)} size={56} />
          </button>
        </Show>
        <div class={styles.texts}>
          <Marquee class={styles.title} text={track().title} />
          <button
            type="button"
            class={styles.performer}
            tabIndex={TAB_INDEX}
            disabled={track().artist_id === undefined}
            onClick={() => navigation.openArtist({id: track().artist_id, name: track().performer})}
          >
            <Marquee text={track().performer} />
          </button>
        </div>
        <Show when={!isFile()}>
          <Heart item={{kind: 'track', item: track()}} class={styles.round} />
        </Show>
        <Menu navigation={navigation} hide={() => popup.hide()} />
      </div>
      <Show keyed when={pane() === 'lyrics' && track()}>
        {(track) => <div class={styles.pane}><Lyrics track={track} /></div>}
      </Show>
      <Show when={pane() === 'queue'}>
        <div class={styles.pane}><Queue navigation={navigation} /></div>
      </Show>
      <div class={classNames(styles.controls, clip.shown() && styles.controlsHidden)}>
        <Line />
        <Transport />
      </div>
      <Show when={pane() === 'cover' || isWide()}><Volume /></Show>
      <div class={styles.bottom}>
        <PaneButton icon="message_text" label="Pluma.Music.Lyrics" on={pane() === 'lyrics'} onClick={() => toggle('lyrics')} />
        <Show when={track().pFlags.has_clip}>
          <PaneButton label="Pluma.Music.Clip" on={clip.shown()} busy={clip.waits()} onClick={showClip}>
            <Show when={!clip.waits()} fallback={<PreloaderTsx class={styles.clipPreloader} />}><IconTsx icon="videocamera" /></Show>
          </PaneButton>
        </Show>
        <Show when={!isFile()}>
          <PaneButton
            label={downloadOf(track().id)?.state === 'done' ? 'Pluma.Music.RemoveDownload' : 'Pluma.Music.Download'}
            onClick={() => toggleDownload(track())}
          >
            <DownloadMark status={downloadOf(track().id)} />
          </PaneButton>
        </Show>
        <PaneButton icon="list" label="Pluma.Music.UpNext" on={pane() === 'queue'} onClick={() => toggle('queue')} />
      </div>
    </div>
  );
}

function PaneButton(props: {icon?: Icon, label: LangPackKey, on?: boolean, busy?: boolean, onClick: () => void, children?: JSX.Element}) {
  return (
    <button
      type="button"
      class={classNames(styles.paneButton, props.on && styles.paneButtonOn)}
      tabIndex={TAB_INDEX}
      aria-pressed={props.on}
      aria-busy={props.busy}
      aria-label={I18n.format(props.label, true)}
      title={I18n.format(props.label, true)}
      onClick={() => props.onClick()}
    >
      {props.children ?? <IconTsx icon={props.icon} />}
    </button>
  );
}

/** The colours of the picture behind it all: the picture itself, blurred, and washed out for the text */
function Backdrop() {
  return (
    <div class={styles.backdrop} aria-hidden="true">
      <Cover photo={player.current.cover} colors={getColorsOf(player.current.id)} size={64} />
    </div>
  );
}

function Menu(props: {navigation: PlayerNavigation, hide: () => void}) {
  const listenerSetter = new ListenerSetter();
  onCleanup(() => listenerSetter.removeAll());
  // * of the track that plays as it is opened
  const buttons = createMemo((): ButtonMenuItemOptionsVerifiable[] => {
    const {current, currentEntry} = player;
    if(!current) return [];
    return [
      ...(currentEntry.source ? [{
        icon: 'message_jump' as Icon,
        text: 'Message.Context.Goto' as LangPackKey,
        onClick: () => {
          props.hide();
          openPlayingSource();
        }
      }] : []),
      ...(isFileTrack(current) ? [] : getTrackMenu(current, props.navigation))
    ];
  });

  return (
    <Show keyed when={buttons().length && buttons()}>
      {(buttons) => {
        const button = ButtonMenuToggle({
          listenerSetter,
          direction: 'bottom-left',
          buttonOptions: {ariaLabel: 'MultiAccount.More', noRipple: true},
          buttons
        });
        button.classList.add(styles.round);
        return button;
      }}
    </Show>
  );
}

function Line() {
  let line!: HTMLDivElement;
  const {state} = player;
  const time = createPlayerTime(() => line);
  const [moved, setMoved] = createSignal<number>();
  const duration = () => state.loaded && Number.isFinite(state.media?.duration) ? state.media.duration : player.current.duration;
  const shown = () => Math.min(moved() ?? time(), duration());
  return (
    <div class={styles.lineBox} ref={line}>
      <Slider
        class={styles.lineSlider}
        value={time()}
        max={duration()}
        label={I18n.format('AccDescr.PlaybackPosition', true)}
        valueText={toHHMMSS(shown())}
        onInput={setMoved}
        onChange={(value) => {
          setMoved(undefined);
          player.seek(value);
        }}
      />
      <div class={styles.times} dir="ltr">
        <span>{toHHMMSS(shown())}</span>
        <Show when={state.status === 'failed'}><span class={styles.preparing} dir="auto">{i18n('Pluma.Music.PlayFailed')}</span></Show>
        <span>-{toHHMMSS(Math.max(0, duration() - shown()))}</span>
      </div>
    </div>
  );
}

function Transport() {
  let icon!: HTMLDivElement;
  const {state} = player;
  const waits = () => state.status === 'preparing' || state.buffering;
  const setIcon = createPlayPauseIcon(() => icon);
  createEffect(() => setIcon(state.status === 'playing'));
  // * they run along the tape, not the line
  return (
    <div class={styles.transport} dir="ltr">
      <button
        type="button"
        class={styles.side}
        tabIndex={TAB_INDEX}
        aria-label={I18n.format('KeyboardShortcuts.Action.PreviousMedia', true)}
        onClick={() => player.previous()}
      >
        <SkipIcon back />
      </button>
      <button
        type="button"
        class={styles.play}
        tabIndex={TAB_INDEX}
        aria-label={I18n.format(state.status === 'playing' ? 'Pause' : 'Play', true)}
        aria-busy={waits()}
        onClick={() => player.toggle()}
      >
        <div class={styles.playIcon} classList={{hide: waits()}} ref={icon} />
        <Show when={waits()}><PreloaderTsx class={styles.preloader} /></Show>
      </button>
      <button
        type="button"
        class={styles.side}
        tabIndex={TAB_INDEX}
        disabled={!player.getSide(true, true).length}
        aria-label={I18n.format('KeyboardShortcuts.Action.NextMedia', true)}
        onClick={() => player.next()}
      >
        <SkipIcon />
      </button>
    </div>
  );
}

/** The two triangles of the prototype; upstream's own glyph is an animation of a small size */
function SkipIcon(props: {back?: boolean}) {
  return (
    <svg viewBox="0 0 36 24" class={classNames(styles.skip, props.back && styles.skipBack)} aria-hidden="true">
      <path d="M2.6 3.3c0-1.2 1.3-1.9 2.3-1.3l12.2 7.6V3.3c0-1.2 1.3-1.9 2.3-1.3l13.7 8.6c1 .6 1 2.1 0 2.7L19.4 22c-1 .6-2.3-.1-2.3-1.3v-6.3L4.9 22c-1 .6-2.3-.1-2.3-1.3z" />
    </svg>
  );
}

function Volume() {
  return (
    <div class={styles.volume} dir="ltr">
      <IconTsx icon="volume_mute_filled" />
      <VolumeLine class={styles.volumeSlider} />
      <IconTsx icon="volume_up_filled" />
    </div>
  );
}

/** The volume of the app's player, common with its videos */
export function VolumeLine(props: {class?: string}) {
  const [params, setParams] = createSignal(untrack(() => appMediaPlaybackController.getPlaybackParams()));
  subscribeOn(appMediaPlaybackController)('playbackParams', setParams);
  const volume = () => params().muted ? 0 : params().volume;
  const set = (value: number) => {
    appMediaPlaybackController.volume = value;
    appMediaPlaybackController.muted = !value;
  };
  return (
    <Slider
      class={props.class}
      value={volume()}
      max={1}
      label={I18n.format('AccDescr.Volume', true)}
      valueText={Math.round(volume() * 100) + '%'}
      onInput={set}
      onChange={set}
    />
  );
}
