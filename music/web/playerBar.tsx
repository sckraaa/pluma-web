import {createEffect, createSignal, onCleanup, Show} from 'solid-js';
import createAudioAnimatedIcon, {createPlayPauseIcon} from '@components/audioAnimatedIcon';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import MediaProgressLine from '@components/mediaProgressLine';
import {PreloaderTsx} from '@components/putPreloader';
import I18n, {i18n} from '@lib/langPack';
import classNames from '@helpers/string/classNames';
import toHHMMSS from '@helpers/string/toHHMMSS';
import {Heart} from '@components/plumaMusic/controls';
import Cover from '@components/plumaMusic/cover';
import {getColorsOf} from '@components/plumaMusic/palette';
import {isFileTrack} from '@components/plumaMusic/chatQueue';
import openPlayer, {shareCurrent, VolumeLine} from '@components/plumaMusic/fullPlayer';
import player, {closePlayer} from '@components/plumaMusic/player';
import {TAB_INDEX} from '@components/plumaMusic/screen';
import Slider from '@components/plumaMusic/slider';
import {createPlayerTime} from '@components/plumaMusic/time';
import styles from '@components/plumaMusic/music.module.scss';

/** Where the track is, to seek by; upstream's line, as the bar over a chat has */
function Progress(props: {media: HTMLMediaElement, duration: number}) {
  const line = new MediaProgressLine({withTransition: true, useTransform: true});
  line.container.classList.add(styles.barProgress);
  createEffect(() => line.setMedia({media: props.media, duration: props.duration || undefined}));
  onCleanup(() => line.removeListeners());
  return line.container;
}

/**
 * The player at the bottom of the section's tabs: it shows the track that is awaited, which
 * upstream's own bar at the top knows nothing of, and is the only one where the section takes the
 * whole window (a computer) or the whole screen (a phone). A wide one has all the buttons.
 */
export default function PlayerBar() {
  const {state} = player;
  const waits = () => state.status === 'preparing' || state.buffering;
  const nextIcon = createAudioAnimatedIcon('forward');
  const previousIcon = createAudioAnimatedIcon('rewind');

  return (
    <Show when={player.current}>
      <div class={styles.bar} role="group" aria-label={I18n.format('Pluma.Music.Title', true)}>
        <Show keyed when={state.loaded && state.media}>
          {(media) => <div class={styles.barLine} dir="ltr"><Progress media={media} duration={player.current?.duration} /></div>}
        </Show>
        <button
          type="button"
          class={styles.barOpen}
          tabIndex={TAB_INDEX}
          aria-label={I18n.format('Pluma.Music.NowPlaying', true)}
          onClick={() => openPlayer()}
        />
        <div class={styles.barTrack}>
          <Cover photo={player.current.cover} colors={getColorsOf(player.current.id)} size={56} class={styles.barCover} />
          <div class={styles.barText}>
            <div class={styles.barTitle} dir="auto">{player.current.title}</div>
            <div class={classNames(styles.barSubtitle, state.status === 'failed' && styles.barFailed)} dir="auto" aria-live="polite">
              <Show when={state.status !== 'preparing'} fallback={i18n('Pluma.Music.Preparing')}>
                <Show when={state.status !== 'failed'} fallback={i18n('Pluma.Music.PlayFailed')}>
                  {player.current.performer}
                </Show>
              </Show>
            </div>
          </div>
          <Show when={!isFileTrack(player.current)}>
            <Heart item={{kind: 'track', item: player.current}} />
          </Show>
        </div>
        <div class={styles.barMiddle}>
          <div class={styles.barButtons} dir="ltr">
            <ButtonIconTsx
              class={styles.barWide}
              tabIndex={TAB_INDEX}
              aria-label={I18n.format('KeyboardShortcuts.Action.PreviousMedia', true)}
              onClick={() => {
                previousIcon.play();
                player.previous();
              }}
            >
              {previousIcon.element}
            </ButtonIconTsx>
            <PlayPause waits={waits()} />
            <ButtonIconTsx
              tabIndex={TAB_INDEX}
              disabled={!player.getSide(true, true).length}
              aria-label={I18n.format('KeyboardShortcuts.Action.NextMedia', true)}
              onClick={() => {
                nextIcon.play();
                player.next();
              }}
            >
              {nextIcon.element}
            </ButtonIconTsx>
          </div>
          <WideLine />
        </div>
        <div class={styles.barEnd}>
          <ButtonIconTsx
            icon="quote"
            class={styles.barWide}
            tabIndex={TAB_INDEX}
            aria-label={I18n.format('Pluma.Music.Lyrics', true)}
            onClick={() => openPlayer('lyrics')}
          />
          <ButtonIconTsx
            icon="list"
            class={styles.barWide}
            tabIndex={TAB_INDEX}
            aria-label={I18n.format('Pluma.Music.UpNext', true)}
            onClick={() => openPlayer('queue')}
          />
          <ButtonIconTsx
            icon="forward"
            class={styles.barWide}
            tabIndex={TAB_INDEX}
            aria-label={I18n.format('Forward', true)}
            onClick={shareCurrent}
          />
          <div class={classNames(styles.barWide, styles.barVolume)}><VolumeLine /></div>
          <ButtonIconTsx
            icon="close"
            tabIndex={TAB_INDEX}
            aria-label={I18n.format('Close', true)}
            onClick={closePlayer}
          />
        </div>
      </div>
    </Show>
  );
}

/** The line of a wide bar, between its times */
function WideLine() {
  let line!: HTMLDivElement;
  const time = createPlayerTime(() => line);
  const [moved, setMoved] = createSignal<number>();
  const shown = () => Math.min(moved() ?? time(), player.current.duration);
  return (
    <div class={styles.barWideLine} dir="ltr" ref={line}>
      <span>{toHHMMSS(shown())}</span>
      <Slider
        value={time()}
        max={player.current.duration}
        label={I18n.format('AccDescr.PlaybackPosition', true)}
        valueText={toHHMMSS(shown())}
        onInput={setMoved}
        onChange={(value) => {
          setMoved(undefined);
          player.seek(value);
        }}
      />
      <span>{toHHMMSS(player.current.duration)}</span>
    </div>
  );
}

function PlayPause(props: {waits: boolean}) {
  let icon!: HTMLDivElement;
  const {state} = player;
  const setIcon = createPlayPauseIcon(() => icon);
  createEffect(() => setIcon(state.status === 'playing'));
  return (
    <ButtonIconTsx
      class={styles.barPlay}
      tabIndex={TAB_INDEX}
      aria-label={I18n.format(state.status === 'playing' || state.status === 'preparing' ? 'Pause' : 'Play', true)}
      aria-busy={props.waits}
      onClick={() => player.toggle()}
    >
      <div class={styles.barPlayIcon} classList={{hide: props.waits}} ref={icon} />
      <Show when={props.waits}><PreloaderTsx class={styles.barPreloader} /></Show>
    </ButtonIconTsx>
  );
}
