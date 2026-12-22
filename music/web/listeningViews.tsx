/* The line in the title of a chat, the mark in the list of chats and the strip of a profile */

import {createMemo, Show} from 'solid-js';
import {render} from 'solid-js/web';
import cancelEvent from '@helpers/dom/cancelEvent';
import type {Middleware} from '@helpers/middleware';
import attachClickEventRef from '@helpers/solid/attachClickEventRef';
import classNames from '@helpers/string/classNames';
import I18n, {i18n} from '@lib/langPack';
import rootScope from '@lib/rootScope';
import {isFileTrack} from '@components/plumaMusic/chatQueue';
import {listeningOf} from '@components/plumaMusic/listening';
import player from '@components/plumaMusic/player';
import type {Track} from '@components/plumaMusic/types';
import {unwrap} from 'solid-js/store';
import styles from '@components/plumaMusic/listening.module.scss';

/** Three bars that move while the music plays */
function createBars(className?: string) {
  const bars = document.createElement('span');
  bars.className = classNames(styles.bars, className);
  bars.setAttribute('aria-hidden', 'true');
  bars.append(...[1, 2, 3].map(() => document.createElement('i')));
  return bars;
}

const nameOf = ({performer, title}: Track) => [performer, title].filter(Boolean).join(' — ');

/** "listening to Zivert — Life", in the place of "online"; nothing when the person listens to nothing */
export function getListeningStatus(peerId: PeerId): HTMLElement | undefined {
  const track = listeningOf(peerId);
  if(!track) return;
  const element = document.createElement('span');
  element.classList.add('online', styles.status);
  element.append(
    createBars(),
    i18n('Pluma.Music.ListeningTo'),
    ' ' + nameOf(track)
  );
  return element;
}

/** The mark beside a name in the list of chats */
export function appendListeningMark(container: HTMLElement, peerId: PeerId, middleware: Middleware) {
  const mark = document.createElement('span');
  mark.classList.add(styles.mark);
  container.append(mark);
  const dispose = render(() => {
    const track = createMemo(() => listeningOf(peerId));
    return (
      <Show when={track()}>
        <span role="img" aria-label={I18n.format('Pluma.Music.ListeningTo', true) + ' ' + nameOf(track())}>{createBars()}</span>
      </Show>
    );
  }, mark);
  middleware.onClean(dispose);
}

/** What the person of a profile listens to: others' as the server says it, one's own as it plays here */
export function getProfileListening(peerId: PeerId) {
  if(peerId !== rootScope.myId) return listeningOf(peerId);
  const {current, state} = player;
  return state.status === 'playing' && current && !isFileTrack(current) ? current : undefined;
}

/** The strip of a profile, in the place of the profile's own music while the person listens; a press plays the track */
export function ListeningStrip(props: {peerId: PeerId}) {
  const track = createMemo(() => getProfileListening(props.peerId));
  // * one element for good, as the header of a profile takes what it is given once
  return (
    <div class={classNames('profile-music-container', styles.strip)} classList={{hide: !track()}}>
      <div
        class="profile-music"
        role="button"
        aria-label={track() && I18n.format('Pluma.Music.ListeningTo', true) + ' ' + nameOf(track())}
        ref={attachClickEventRef((e) => {
          cancelEvent(e);
          const track = getProfileListening(props.peerId);
          if(track && !player.isCurrent(track.id)) player.play([unwrap(track)]);
          else if(props.peerId !== rootScope.myId) player.toggle();
        })}
      >
        <div class="profile-music-inner">
          {createBars(styles.stripBars)}
          <span class="profile-music-performer text-overflow-no-wrap" dir="auto">{track()?.title}</span>
          <span class="profile-music-title text-overflow-no-wrap" dir="auto">{track()?.performer && '\u00a0-\u00a0' + track().performer}</span>
        </div>
      </div>
    </div>
  );
}
