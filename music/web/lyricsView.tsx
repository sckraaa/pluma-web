import {createEffect, createMemo, createSignal, For, on, onCleanup, Show, untrack} from 'solid-js';
import {IconTsx} from '@components/iconTsx';
import liteMode from '@helpers/liteMode';
import classNames from '@helpers/string/classNames';
import {i18n} from '@lib/langPack';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import rootScope from '@lib/rootScope';
import {isFileTrack} from '@components/plumaMusic/chatQueue';
import {createLoad} from '@components/plumaMusic/loading';
import {lineAt, LyricsLine} from '@components/plumaMusic/lyrics';
import player from '@components/plumaMusic/player';
import {LoadError, Loading, TAB_INDEX} from '@components/plumaMusic/screen';
import {createPlayerTime} from '@components/plumaMusic/time';
import type {Lyrics as Words, Track} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/player.module.scss';

/** How long the text stays where the user has scrolled it before it follows the music again */
const HANDS_OFF = 4000;
/** A line lights up a little before it is sung, as one reads ahead */
const AHEAD = .25;
/** Seconds from a pressed line within which the music is at it */
const PRESSED = 2;

/** The words of a track: with their times they go along with the music, and a press on a line rewinds to it */
export default function Lyrics(props: {track: Track}) {
  const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
  const lyrics = createLoad<Words>(() => {
    return isFileTrack(props.track) ? Promise.resolve({synced: false, lines: []}) : appPlumaMusicManager.getLyrics(props.track.id);
  });

  return (
    <Show
      when={lyrics.data()}
      fallback={<Show when={lyrics.error()} fallback={<Loading />}><LoadError error={lyrics.error()} onRetry={lyrics.reload} /></Show>}
    >
      <Show
        when={lyrics.data().lines.length}
        fallback={<div class={styles.nothing}><IconTsx icon="quote" />{i18n('Pluma.Music.NoLyrics')}</div>}
      >
        <Show when={lyrics.data().synced} fallback={<Plain lines={lyrics.data().lines} />}>
          <Synced lines={lyrics.data().lines} />
        </Show>
      </Show>
    </Show>
  );
}

function Plain(props: {lines: LyricsLine[]}) {
  return (
    <div class={classNames(styles.lyrics, styles.lyricsPlain)}>
      <For each={props.lines}>{({text}) => <p dir="auto">{text || '\u00a0'}</p>}</For>
    </div>
  );
}

function Synced(props: {lines: LyricsLine[]}) {
  let container!: HTMLDivElement;
  const elements: HTMLElement[] = [];
  const time = createPlayerTime();
  // * a line that was pressed is the one at once: its moment comes when the sound of it has loaded
  const [pressed, setPressed] = createSignal<number>();
  const current = createMemo(() => pressed() ?? lineAt(props.lines, time() + AHEAD));
  createEffect(on(time, (time) => {
    const line = props.lines[untrack(pressed)];
    if(line && Math.abs(time - line.time) < PRESSED) setPressed(undefined);
  }));
  const [free, setFree] = createSignal(false);

  let timer: number;
  const onHands = () => {
    clearTimeout(timer);
    setFree(true);
    timer = window.setTimeout(() => setFree(false), HANDS_OFF);
  };
  onCleanup(() => clearTimeout(timer));

  // * the line sung stands in the upper third, where the eye rests on what comes
  createEffect(on([current, free], ([index, free], before) => {
    const element = elements[Math.max(0, index)];
    if(free || !element) return;
    container.scrollTo({
      top: element.offsetTop - container.clientHeight * .3,
      behavior: before && liteMode.isAvailable('motion') ? 'smooth' : 'instant'
    });
  }));

  return (
    <div class={classNames(styles.lyrics, free() && styles.lyricsFree)} ref={container} onWheel={onHands} onTouchMove={onHands}>
      <For each={props.lines}>{(line, index) => (
        <button
          type="button"
          ref={(el) => elements[index()] = el}
          class={classNames(styles.line, index() === current() && styles.lineOn)}
          // * the further from the voice the fainter, as in the prototype
          style={{'--far': Math.min(3, Math.abs(index() - current()))}}
          tabIndex={TAB_INDEX}
          aria-current={index() === current() || undefined}
          dir="auto"
          onClick={() => {
            clearTimeout(timer);
            setFree(false);
            setPressed(index());
            player.seek(line.time);
            player.resume();
          }}
        >
          {line.text || '♪'}
        </button>
      )}</For>
    </div>
  );
}
