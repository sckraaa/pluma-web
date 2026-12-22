/*
 * The section's media in a chat (task 150 of the server repository): the track of a message, in a
 * bubble and in the shared music of the chat, and the card of an album or a playlist.
 */

import {createEffect, createRoot, createSignal, JSX, onCleanup, Show} from 'solid-js';
import {render} from 'solid-js/web';
import type {Message, MessageMedia} from '@layer';
import A11yButton from '@components/a11yButton';
import {createPlayPauseIcon} from '@components/audioAnimatedIcon';
import {PreloaderTsx} from '@components/putPreloader';
import type LazyLoadQueue from '@components/lazyLoadQueue';
import WebPageBox from '@components/wrappers/webPage';
import wrapSenderToPeer from '@components/wrappers/senderToPeer';
import wrapSentTime from '@components/wrappers/sentTime';
import Modes from '@config/modes';
import cancelEvent from '@helpers/dom/cancelEvent';
import {attachClickEvent} from '@helpers/dom/clickEvent';
import {formatFullSentTime} from '@helpers/date';
import type {Middleware} from '@helpers/middleware';
import attachClickEventRef from '@helpers/solid/attachClickEventRef';
import {subscribeOn} from '@helpers/solid/subscribeOn';
import classNames from '@helpers/string/classNames';
import toHHMMSS from '@helpers/string/toHHMMSS';
import I18n, {i18n, joinElementsWith} from '@lib/langPack';
import rootScope from '@lib/rootScope';
import wrapEmojiText from '@lib/richTextProcessor/wrapEmojiText';
import type {MusicPage} from '@components/plumaMusic';
import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';
import {playMessage} from '@components/plumaMusic/chatPlay';
import Cover from '@components/plumaMusic/cover';
import {getMusicItem, MusicMedia, TrackMedia} from '@components/plumaMusic/media';
import {getColorsOf} from '@components/plumaMusic/palette';
import player from '@components/plumaMusic/player';
import {createPlayerTime} from '@components/plumaMusic/time';
import styles from '@components/plumaMusic/chat.module.scss';

const SEPARATOR = ' • ';

/**
 * The line of a message only shows (the owner's rule): nobody drags it, rewinding is the player's.
 * With a timecode it is there from the start and stands on it; without one, only while the message
 * plays. The time under it is a caption. Closing the player puts the line back to the timecode.
 */
function TrackLine(props: {media: TrackMedia, place: number, ref: (line: HTMLDivElement) => void}) {
  const part = () => Math.min(1, props.place / (props.media.track.duration || 1));
  // * a press on the line does nothing: it does not fall through to the button over it
  return (
    <div class={styles.progress} ref={attachClickEventRef(cancelEvent)}>
      <div class={styles.line} dir="ltr" ref={props.ref}>
        <div class={styles.lineFill} style={{width: part() * 100 + '%'}} />
      </div>
    </div>
  );
}

function PlayButton(props: {isCurrent: boolean, media: TrackMedia, lazyLoadQueue?: LazyLoadQueue}) {
  let icon!: HTMLDivElement;
  const {track} = props.media;
  const isPlaying = () => props.isCurrent && player.state.status === 'playing';
  const waits = () => props.isCurrent && (player.state.status === 'preparing' || player.state.buffering);
  const setIcon = createPlayPauseIcon(() => icon);
  createEffect(() => setIcon(isPlaying()));
  return (
    <div class={styles.cover}>
      <Cover photo={track.cover} colors={getColorsOf(track.id)} size={48} circle lazyLoadQueue={props.lazyLoadQueue} />
      <div class={styles.scrim}>
        <div class={styles.playIcon} classList={{hide: waits()}} ref={icon} />
        <Show when={waits()}><PreloaderTsx class={styles.preloader} /></Show>
      </div>
    </div>
  );
}

function TrackMessage(props: {
  message: Message.message,
  threadId?: number,
  lazyLoadQueue?: LazyLoadQueue,
  /** The second line of a row of the shared music, which has its line only while it plays; in a bubble it is the performer alone */
  subtitle?: JSX.Element,
  titleRight?: JSX.Element,
  /** A bubble: its time stands under the names */
  footRef?: (foot: HTMLElement) => void
}) {
  // * a message being sent gets its id later, and the queue names it by that one
  const [message, setMessage] = createSignal(props.message);
  subscribeOn(rootScope)('message_sent', ({tempId, message: sent}) => {
    const {mid, peerId} = message();
    if(tempId === mid && sent.peerId === peerId) setMessage(sent as Message.message);
  });
  const media = () => message().media as TrackMedia;
  const {track} = props.message.media as TrackMedia;
  const isCurrent = () => player.isMessageCurrent(message().peerId, message().mid);
  const isGone = () => !player.canPlay(track);
  const isBubble = !!props.footRef;
  const hasLine = () => isCurrent() || (isBubble && media().start_ts !== undefined);
  const [line, setLine] = createSignal<HTMLDivElement>();
  const time = createPlayerTime(line, isCurrent);
  const place = () => isCurrent() ? time() : media().start_ts ?? 0;
  const onClick = (e: MouseEvent) => {
    cancelEvent(e);
    if(isCurrent()) player.toggle();
    else playMessage(message(), props.threadId);
  };

  return (
    <div
      class={classNames('pluma-track', styles.track, isGone() && styles.gone)}
      data-mid={message().mid}
      data-peer-id={message().peerId}
      // * pressed twice it is paused and goes on; the chat takes a double press for a reply
      on:dblclick={(e: Event) => e.stopPropagation()}
    >
      <A11yButton
        class={styles.head}
        aria-label={I18n.format(isCurrent() && player.state.status === 'playing' ? 'Pause' : 'Play', true)}
        ref={attachClickEventRef(onClick)}
      >
        <PlayButton isCurrent={isCurrent()} media={media()} lazyLoadQueue={props.lazyLoadQueue} />
        <div class={styles.names}>
          <div class={styles.title}>
            <span class={styles.titleText} dir="auto">{wrapEmojiText(track.title)}</span>
            {props.titleRight}
          </div>
          <div class={styles.performer} dir="auto">
            <Show when={!isGone()} fallback={i18n('Pluma.Music.TrackUnavailable')}>
              {props.subtitle ?? wrapEmojiText(track.performer)}
            </Show>
          </div>
        </div>
      </A11yButton>
      <Show when={hasLine()}>
        <TrackLine media={media()} place={place()} ref={setLine} />
      </Show>
      <div class={styles.foot}>
        <span class={styles.time}>{hasLine() && toHHMMSS(place())}</span>
        <div ref={props.footRef} />
      </div>
    </div>
  );
}

type BubbleOptions = {
  message: Message.message,
  media: MusicMedia,
  threadId?: number,
  middleware: Middleware,
  lazyLoadQueue: LazyLoadQueue,
  /** What a press of the card does, as the chat keeps it for the boxes of links */
  onCardClick: (box: HTMLElement, callback: () => void) => void
};

/** The content of a bubble with the section's media; `foot` is where the time of the message goes */
export function wrapMusicMessage(options: BubbleOptions): {element: HTMLElement, foot?: HTMLElement} {
  const {message, media, middleware, lazyLoadQueue, threadId} = options;
  if(media._ !== 'messageMediaPlumaTrack') {
    return {element: wrapCard(options)};
  }

  const element = document.createElement('div');
  element.classList.add(styles.bubble);
  let foot: HTMLElement;
  const dispose = render(() => (
    <TrackMessage message={message} threadId={threadId} lazyLoadQueue={lazyLoadQueue} footRef={(ref) => foot = ref} />
  ), element);
  middleware.onClean(dispose);
  return {element, foot};
}

/** A track in the shared music of a chat, or found by a search in all of them */
export async function wrapMusicRow({message, threadId, showSender, middleware, lazyLoadQueue}: {
  message: Message.message,
  threadId?: number,
  showSender?: boolean,
  middleware: Middleware,
  lazyLoadQueue: LazyLoadQueue
}) {
  const {track} = message.media as MessageMedia.messageMediaPlumaTrack;
  const subtitle = document.createElement('span');
  subtitle.append(...joinElementsWith([
    wrapEmojiText(track.performer),
    toHHMMSS(track.duration),
    showSender ? await wrapSenderToPeer(message) : formatFullSentTime(message.date)
  ], SEPARATOR));
  const element = document.createElement('div');
  element.classList.add(styles.row);
  const dispose = render(() => (
    <TrackMessage
      message={message}
      threadId={threadId}
      lazyLoadQueue={lazyLoadQueue}
      subtitle={subtitle}
      titleRight={showSender ? wrapSentTime(message) : undefined}
    />
  ), element);
  middleware.onClean(dispose);
  return element;
}

/** An album or a playlist: the box of a link, whose button opens it in the section */
function wrapCard({media, middleware, lazyLoadQueue, onCardClick}: BubbleOptions) {
  const music = getMusicItem(media);
  const open = () => hotReloadGuard.appSidebarLeft.openMusic(music as MusicPage);
  const cover = document.createElement('div');
  cover.classList.add(styles.cardCover);
  return createRoot((dispose) => {
    middleware.onClean(dispose);
    let box: HTMLElement;
    const count = I18n.format('Pluma.Music.Tracks', true) + ': ' + (music.item as {tracks_count: number}).tracks_count;
    onCleanup(render(() => (
      <Cover photo={(music.item as {cover?: any}).cover} colors={getColorsOf(music.item.id)} size={48} lazyLoadQueue={lazyLoadQueue} />
    ), cover));
    // * the box does nothing for a press on its picture, which for a link is a media of its own
    onCleanup(attachClickEvent(cover, (e) => {
      cancelEvent(e);
      open();
    }));
    WebPageBox({
      name: {content: i18n(music.kind === 'album' ? 'Pluma.Music.Album' : 'Pluma.Music.Playlist')},
      title: wrapEmojiText(music.item.title),
      text: music.kind === 'album' ?
        [music.item.performer, music.item.year].filter(Boolean).join(' · ') :
        (music.item as {about?: string}).about || count,
      media: {content: cover, position: 'top', photoSize: 'square'},
      footer: {content: i18n('Pluma.Music.Open')},
      clickable: true,
      class: styles.card,
      ref: (el) => {
        box = el;
        onCardClick(el, open);
      }
    });
    if(Modes.a11y) box.tabIndex = 0;
    return box;
  });
}
