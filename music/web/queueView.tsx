import {createEffect, createSignal, For, JSX, onCleanup, Show} from 'solid-js';
import {unwrap} from 'solid-js/store';
import appMediaPlaybackController from '@components/appMediaPlaybackController';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import {IconTsx} from '@components/iconTsx';
import {createSortableList} from '@helpers/solid/createSortableList';
import createContextMenu from '@helpers/dom/createContextMenu';
import ListenerSetter from '@helpers/listenerSetter';
import {subscribeOn} from '@helpers/solid/subscribeOn';
import classNames from '@helpers/string/classNames';
import I18n, {i18n, LangPackKey} from '@lib/langPack';
import {useAppState} from '@stores/appState';
import {isFileTrack} from '@components/plumaMusic/chatQueue';
import Cover from '@components/plumaMusic/cover';
import Marquee from '@components/plumaMusic/marquee';
import {getTrackMenu} from '@components/plumaMusic/menus';
import {getColorsOf} from '@components/plumaMusic/palette';
import player from '@components/plumaMusic/player';
import type {PlayerEntry} from '@components/plumaMusic/playerCore';
import {PlayerNavigation, TAB_INDEX} from '@components/plumaMusic/screen';
import styles from '@components/plumaMusic/player.module.scss';

function Toggle(props: {icon: JSX.Element, on: boolean, label: LangPackKey, onClick: () => void}) {
  return (
    <button
      type="button"
      class={classNames(styles.toggle, props.on && styles.toggleOn)}
      tabIndex={TAB_INDEX}
      aria-pressed={props.on}
      aria-label={I18n.format(props.label, true)}
      title={I18n.format(props.label, true)}
      onClick={() => props.onClick()}
    >
      {typeof props.icon === 'string' ? <IconTsx icon={props.icon as Icon} /> : props.icon}
    </button>
  );
}

function EndlessIcon() {
  return (
    <svg viewBox="0 0 24 24" class={styles.endless} aria-hidden="true">
      <path d="M12 12c-1.7-2.3-3-3.8-5.2-3.8a3.8 3.8 0 0 0 0 7.6c2.2 0 3.5-1.5 5.2-3.8s3-3.8 5.2-3.8a3.8 3.8 0 0 1 0 7.6c-2.2 0-3.5-1.5-5.2-3.8z" />
    </svg>
  );
}

/** What plays next: put in order by dragging, shuffled, repeated, and gone on with after its end */
export default function Queue(props: {navigation: PlayerNavigation}) {
  let container!: HTMLDivElement;
  const {state} = player;
  const next = () => state.entries.slice(state.index + 1);
  const sortable = createSortableList<PlayerEntry>({
    items: next,
    getId: ({mid}) => mid,
    container: () => container,
    onReorder: (entries) => player.reorderNext(entries.map(({mid}) => mid))
  });

  const [params, setParams] = createSignal(appMediaPlaybackController.getPlaybackParams());
  subscribeOn(appMediaPlaybackController)('playbackParams', setParams);
  // * none, the queue, the track: as the bar over a chat goes about it
  const changeRepeat = () => {
    const {round, loop} = params();
    if(!round) {
      appMediaPlaybackController.round = true;
    } else {
      appMediaPlaybackController.loop = !loop;
      if(loop) appMediaPlaybackController.round = false;
    }

    player.updateAutoplay();
  };

  const [appState, setAppState] = useAppState();
  const autoplay = () => appState.plumaMusicAutoplay ?? true;
  const changeAutoplay = async() => {
    await setAppState('plumaMusicAutoplay', !autoplay());
    player.updateAutoplay();
  };
  /** A chat's music and a radio go on by themselves */
  const hasAutoplay = () => !player.currentEntry?.source;

  /** What happens after the last track: at the end of the list, under its title in a wide window */
  const foot = (): LangPackKey => {
    if(!hasAutoplay()) return;
    if(autoplay() && !params().round) return 'Pluma.Music.AutoplayText';
    return next().length ? 'Pluma.Music.QueueStops' : 'Pluma.Music.QueueEmpty';
  };

  const attachMenu = (el: HTMLElement, entry: PlayerEntry) => {
    const listenerSetter = new ListenerSetter();
    onCleanup(() => listenerSetter.removeAll());
    createContextMenu({
      listenTo: el,
      listenerSetter,
      buttons: [{
        icon: 'minus',
        text: 'Pluma.Music.RemoveFromQueue',
        onClick: () => player.remove(({mid}) => mid === entry.mid)
      }, ...(isFileTrack(entry.track) ? [] : getTrackMenu(unwrap(entry.track), props.navigation))]
    });
  };

  createEffect(() => {
    // * the queue is long and what plays may be deep in it: what is next starts from the top
    void state.index;
    container.scrollTop = 0;
  });

  return (
    <div class={styles.queue}>
      <div class={styles.queueHead}>
        <span class={styles.queueTitle}>{i18n('Pluma.Music.UpNext')}</span>
        <Toggle icon="shuffle" on={false} label="Pluma.Music.Shuffle" onClick={() => player.shuffleNext()} />
        <Toggle
          icon={params().loop ? 'audio_repeat_single' : 'audio_repeat'}
          on={params().round || params().loop}
          label="Pluma.Music.Repeat"
          onClick={changeRepeat}
        />
        <Show when={hasAutoplay()}>
          <Toggle icon={<EndlessIcon />} on={autoplay()} label="Pluma.Music.Autoplay" onClick={changeAutoplay} />
        </Show>
      </div>
      <Show when={foot()}><div class={classNames(styles.queueFoot, styles.wideFoot)}>{i18n(foot())}</div></Show>
      <div class={classNames(styles.queueList, 'scrollable', 'scrollable-y')} ref={container}>
        <For each={next()}>{(entry) => (
          <div
            class={classNames(styles.queueRow, !player.canPlay(entry.track) && styles.queueGone)}
            ref={(el) => {
              sortable.itemRef(entry.mid)(el);
              attachMenu(el, entry);
            }}
            style={sortable.itemStyle(entry.mid)}
            role="button"
            tabIndex={TAB_INDEX}
            onClick={() => player.goTo(entry.mid)}
          >
            <Cover photo={entry.track.cover} colors={getColorsOf(entry.track.id)} size={44} class={styles.queueCover} />
            <div class={styles.queueNames}>
              <Marquee text={entry.track.title} />
              <div class={styles.faint} dir="auto">{entry.track.performer}</div>
            </div>
            <ButtonIconTsx
              icon="menu"
              class={styles.queueHandle}
              tabIndex={-1}
              aria-hidden="true"
              onClick={(e) => e.stopPropagation()}
              {...sortable.dragHandleProps(entry.mid)}
            />
          </div>
        )}</For>
        <div class={classNames(styles.queueFoot, styles.narrowFoot)}>
          <Show when={foot()}>{i18n(foot())}</Show>
        </div>
      </div>
    </div>
  );
}
