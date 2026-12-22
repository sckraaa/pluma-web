import {createEffect, onCleanup, Show} from 'solid-js';
import appMediaPlaybackController from '@components/appMediaPlaybackController';
import createAudioAnimatedIcon, {createPlayPauseIcon} from '@components/audioAnimatedIcon';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import MediaProgressLine from '@components/mediaProgressLine';
import {PreloaderTsx} from '@components/putPreloader';
import I18n, {i18n} from '@lib/langPack';
import classNames from '@helpers/string/classNames';
import {Heart} from '@components/plumaMusic/controls';
import Cover from '@components/plumaMusic/cover';
import {getColorsOf} from '@components/plumaMusic/palette';
import player from '@components/plumaMusic/player';
import {TAB_INDEX} from '@components/plumaMusic/screen';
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
 * whole screen (a phone).
 */
export default function PlayerBar() {
  const {state} = player;
  const waits = () => state.status === 'preparing' || state.buffering;
  const nextIcon = createAudioAnimatedIcon('forward');

  return (
    <Show when={player.current}>
      <div class={styles.bar} role="group" aria-label={I18n.format('Pluma.Music.Title', true)}>
        <Show keyed when={state.loaded && state.media}>
          {(media) => <div class={styles.barLine} dir="ltr"><Progress media={media} duration={player.current?.duration} /></div>}
        </Show>
        <Cover photo={player.current.cover} colors={getColorsOf(player.current.id)} size={40} class={styles.barCover} />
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
        <Heart item={{kind: 'track', item: player.current}} />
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
        <ButtonIconTsx
          icon="close"
          tabIndex={TAB_INDEX}
          aria-label={I18n.format('Close', true)}
          onClick={() => {
            // * the app's player closes whatever it holds; with nothing in it only the queue is left
            appMediaPlaybackController.stop(undefined, true);
            player.release();
          }}
        />
      </div>
    </Show>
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
