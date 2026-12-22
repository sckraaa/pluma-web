/*
 * The music under the paperclip (task 151 of the server repository): compact, made for a window of the
 * chat and not a copy of the section. What plays now, what was listened to, the library and a search.
 * A press sends at once; a long press, or Ctrl and a press, chooses several, which go in that order.
 */

import {createEffect, createMemo, createSignal, For, JSX, on, onCleanup, Show, untrack, useContext} from 'solid-js';
import type {MessageEntity} from '@layer';
import type Chat from '@components/chat/chat';
import type {ButtonMenuItemOptionsVerifiable} from '@components/buttonMenu';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import {PAYMENT_REJECTED} from '@components/chat/paidMessagesInterceptor';
import {ChipTab, ChipTabs} from '@components/chipTabs';
import type InputFieldAnimated from '@components/inputFieldAnimated';
import InputFieldMessage from '@components/inputFieldMessage';
import InputSearch from '@components/inputSearch';
import LazyLoadQueue from '@components/lazyLoadQueue';
import PopupElement, {createPopup, PopupContext} from '@components/popups/indexTsx';
import Section from '@components/section';
import {toastNew} from '@components/toast';
import {POSTING_NOT_ALLOWED_MAP} from '@components/chat/postingNotAllowedMap';
import IS_TOUCH_SUPPORTED from '@environment/touchSupport';
import cancelEvent from '@helpers/dom/cancelEvent';
import createContextMenu from '@helpers/dom/createContextMenu';
import {attachContextMenuListener} from '@helpers/dom/attachContextMenuListener';
import getRichValueWithCaret from '@helpers/dom/getRichValueWithCaret';
import ListenerSetter from '@helpers/listenerSetter';
import classNames from '@helpers/string/classNames';
import toHHMMSS from '@helpers/string/toHHMMSS';
import I18n, {i18n, LangPackKey} from '@lib/langPack';
import {isFileTrack} from '@components/plumaMusic/chatQueue';
import Cover from '@components/plumaMusic/cover';
import {createLoad, createPaged} from '@components/plumaMusic/loading';
import {getMusicInput, makeMusicMedia, MusicItem} from '@components/plumaMusic/media';
import {getColorsOf} from '@components/plumaMusic/palette';
import player, {startPreview} from '@components/plumaMusic/player';
import type {Preview} from '@components/plumaMusic/preview';
import {LazyLoadContext, LoadError, Loading, TAB_INDEX, TextButton} from '@components/plumaMusic/screen';
import {TimecodeLine, TimecodeOption} from '@components/plumaMusic/timecode';
import type {MusicItems, Track} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/picker.module.scss';

const RECENT = 5;
const SHOWN = 5;
/** Found albums and playlists stand over the tracks, a few of each */
const FOUND = 3;
/** The server's limit of messages sent one after another, and of what one looks through */
const MAX_CHOSEN = 10;
const SEARCH_DELAY = 300;

type Scope = 'tracks' | 'playlists' | 'albums';
const SCOPES: Record<Scope, LangPackKey> = {
  tracks: 'Pluma.Music.Tracks',
  playlists: 'Pluma.Music.Playlists',
  albums: 'Pluma.Music.Albums'
};

const keyOf = ({kind, item}: MusicItem) => kind + item.id;
const toItems = {
  track: (item: Track): MusicItem => ({kind: 'track', item}),
  albums: (items: MusicItems) => items.albums.map((item): MusicItem => ({kind: 'album', item})),
  playlists: (items: MusicItems) => items.playlists.map((item): MusicItem => ({kind: 'playlist', item}))
};

export default async function showMusicPicker(chat: Chat) {
  if(!await chat.canSend('send_audios')) {
    toastNew({langPackKey: POSTING_NOT_ALLOWED_MAP.send_audios});
    return;
  }

  createPopup(() => (
    <PopupElement class={styles.popup} managers={chat.managers}>
      <Picker chat={chat} />
    </PopupElement>
  ));
}

function Picker(props: {chat: Chat}) {
  const {chat} = props;
  const context = useContext(PopupContext);
  const {appPlumaMusicManager, appMessagesManager} = untrack(() => context.managers);
  const lazyLoadQueue = new LazyLoadQueue();
  const listenerSetter = new ListenerSetter();
  onCleanup(() => {
    lazyLoadQueue.clear();
    listenerSetter.removeAll();
  });

  const [scope, setScope] = createSignal<Scope>('tracks');
  const [query, setQuery] = createSignal('');
  const [selecting, setSelecting] = createSignal(false);
  const [chosen, setChosen] = createSignal<MusicItem[]>([]);
  /** The timecodes chosen here, by the track, and the track whose line is open */
  const [times, setTimes] = createSignal<Record<string, number>>({});
  const [timing, setTiming] = createSignal<string>();
  const setTime = (track: Track, time: number | undefined) => setTimes((times) => ({...times, ['' + track.id]: time}));

  let caption: InputFieldAnimated, sendButton: HTMLElement, sending = false;
  createEffect(() => sendButton?.toggleAttribute('disabled', selecting() && !chosen().length));
  const send = async(items: MusicItem[]) => {
    if(!items.length || sending) return;
    sending = true;
    try {
      if(await chat.input.showSlowModeTooltipIfNeeded({sendingFew: items.length > 1})) return;
      const confirmedPaymentResult = await chat.input.paidMessageInterceptor.prepareStarsForPayment(items.length);
      if(confirmedPaymentResult === PAYMENT_REJECTED) return;

      const text = caption && getRichValueWithCaret(caption.input, true, false) as {value: string, entities: MessageEntity[]};
      const medias = items.map((item) => makeMusicMedia(item, item.kind === 'track' ? times()['' + item.item.id] : undefined));
      context.hide();
      // * among the scheduled messages the time is asked for first
      chat.input.getReadyToSend(() => {
        const sendingParams = {...chat.getMessageSendingParams(), confirmedPaymentResult};
        medias.forEach((musicMedia, index) => {
          appMessagesManager.sendOther({
            ...sendingParams,
            inputMedia: getMusicInput(musicMedia),
            musicMedia,
            // * the caption stands under the last of them, as under an album of files
            caption: index === medias.length - 1 && text?.value.trim() ? {message: text.value, entities: text.entities} : undefined
          });
        });
        chat.input.onMessageSent(false, true);
      });
    } finally {
      sending = false;
    }
  };

  const toggle = (item: MusicItem) => {
    const key = keyOf(item);
    const without = chosen().filter((other) => keyOf(other) !== key);
    if(without.length === chosen().length && without.length >= MAX_CHOSEN) return;
    setSelecting(true);
    setChosen(without.length < chosen().length ? without : [...without, item]);
  };

  const stopSelecting = () => {
    setSelecting(false);
    setChosen([]);
  };

  const rows: RowActions = {
    selecting,
    numberOf: (item) => chosen().findIndex((other) => keyOf(other) === keyOf(item)) + 1,
    press: (item, e) => {
      if(selecting() || e.ctrlKey || e.metaKey) toggle(item);
      else send([item]);
    },
    select: (item) => {
      if(!selecting() || !rows.numberOf(item)) toggle(item);
    },
    timeOf: (track) => times()['' + track.id],
    isTiming: (track) => timing() === '' + track.id,
    setTiming: (track, open) => {
      setTiming(open ? '' + track.id : undefined);
      if(open && times()['' + track.id] === undefined) setTime(track, 0);
    },
    setTime
  };

  let timer: number;
  const search = new InputSearch({
    placeholder: 'Search',
    onChange: (value) => {
      clearTimeout(timer);
      timer = window.setTimeout(() => setQuery(value.trim()), value.trim() ? SEARCH_DELAY : 0);
    }
  });
  onCleanup(() => {
    clearTimeout(timer);
    search.remove();
  });

  const [scrolled, setScrolled] = createSignal(0);
  return (
    <LazyLoadContext.Provider value={lazyLoadQueue}>
      <PopupElement.Header>
        <Show
          when={!selecting()}
          fallback={<ButtonIconTsx icon="close" tabIndex={TAB_INDEX} aria-label={I18n.format('Cancel', true)} onClick={stopSelecting} />}
        >
          <PopupElement.CloseButton />
        </Show>
        <PopupElement.Title>
          <Show when={selecting()} fallback={i18n('Pluma.Music.Title')}>
            {i18n('Pluma.Music.Selected')}{': '}{chosen().length}
          </Show>
        </PopupElement.Title>
        <Show when={!selecting()}>
          <ButtonIconTsx
            icon="checkround"
            class={styles.select}
            tabIndex={TAB_INDEX}
            aria-label={I18n.format('Message.Context.Select', true)}
            onClick={() => setSelecting(true)}
          />
        </Show>
      </PopupElement.Header>
      <div class={styles.search}>{search.container}</div>
      <PopupElement.Body class={styles.body}>
        <PopupElement.Scrollable onScrolledBottom={() => setScrolled((count) => count + 1)}>
          <Show keyed when={query()} fallback={<Browse scope={scope()} onScope={setScope} rows={rows} times={times()} setTime={setTime} scrolled={scrolled()} />}>
            {(q) => <Found load={() => appPlumaMusicManager.search(q, 'all')} rows={rows} />}
          </Show>
        </PopupElement.Scrollable>
      </PopupElement.Body>
      <Show when={selecting()}>
        <div class={styles.footer}>
          <InputFieldMessage
            listenerSetter={listenerSetter}
            ref={(ref) => caption = ref}
            btnProps={{
              ref: (button) => sendButton = button,
              onClick: () => void send(chosen())
            }}
          />
        </div>
      </Show>
    </LazyLoadContext.Provider>
  );

  // --- What is shown without a search ---

  function Browse(props: {
    scope: Scope,
    onScope: (scope: Scope) => void,
    rows: RowActions,
    times: Record<string, number>,
    setTime: (track: Track, time: number | undefined) => void,
    scrolled: number
  }) {
    // * what plays as the window opens: a moment tried here does not take its place
    const now = !player.current || isFileTrack(player.current) ? undefined : player.current;
    const at = player.time;
    return (
      <>
        <Show when={now}>
          <Section name="Pluma.Music.NowPlaying" class={styles.section}>
            <PickerRow item={toItems.track(now)} rows={props.rows} plain />
            <TimecodeOption
              class={styles.option}
              track={now}
              value={props.times['' + now.id]}
              suggested={at}
              onChange={(value) => props.setTime(now, value)}
            />
          </Section>
        </Show>
        <ChipTabs class={styles.scopes} view="surface" value={props.scope} onChange={(value) => props.onScope(value as Scope)}>
          <For each={Object.keys(SCOPES) as Scope[]}>{(name) => <ChipTab value={name}>{i18n(SCOPES[name])}</ChipTab>}</For>
        </ChipTabs>
        <Show when={props.scope === 'tracks'}>
          <Recent rows={props.rows} />
        </Show>
        <Show keyed when={props.scope}>
          {(scope) => <Saved scope={scope} rows={props.rows} scrolled={props.scrolled} />}
        </Show>
      </>
    );
  }

  function Recent(props: {rows: RowActions}) {
    const recent = createLoad(() => appPlumaMusicManager.getHistory('', RECENT));
    return (
      <Show when={recent.data()?.tracks.length}>
        <Section name="Pluma.Music.Home.Recent" class={styles.section}>
          <For each={recent.data().tracks.slice(0, RECENT)}>{(track) => <PickerRow item={toItems.track(track)} rows={props.rows} />}</For>
        </Section>
      </Show>
    );
  }

  function Saved(props: {scope: Scope, rows: RowActions, scrolled: number}) {
    const [all, setAll] = createSignal(props.scope !== 'tracks');
    const list = createPaged<MusicItem>(async(offset) => {
      const items = await appPlumaMusicManager.getLibrary(props.scope, offset);
      return {
        items: props.scope === 'tracks' ? items.tracks.map(toItems.track) : toItems[props.scope](items),
        count: items.count,
        next: items.nextOffset
      };
    });
    createEffect(on(() => props.scrolled, () => all() && list.loadMore(), {defer: true}));
    const shown = createMemo(() => all() ? list.items() : list.items().slice(0, SHOWN));

    return (
      <Show
        when={list.loaded()}
        fallback={<Show when={list.error()} fallback={<Loading />}><LoadError error={list.error()} onRetry={list.retry} /></Show>}
      >
        <Show when={shown().length} fallback={<Empty text="Pluma.Music.EmptyLibraryText" />}>
          <Section name="Pluma.Music.InLibrary" class={styles.section}>
            <For each={shown()}>{(item) => <PickerRow item={item} rows={props.rows} />}</For>
            <Show when={!all() && list.items().length > SHOWN}>
              <TextButton class={styles.more} text="MiniApps.AppsMore" onClick={() => setAll(true)} />
            </Show>
          </Section>
          <Show when={all() && list.hasMore()}><Loading /></Show>
        </Show>
      </Show>
    );
  }
}

function Empty(props: {text: LangPackKey}) {
  return <div class={styles.empty}>{i18n(props.text)}</div>;
}

function Found(props: {load: () => Promise<MusicItems>, rows: RowActions}) {
  const found = createLoad(() => props.load());
  const groups = () => {
    const items = found.data();
    return ([
      ['Pluma.Music.Albums', toItems.albums(items).slice(0, FOUND)],
      ['Pluma.Music.Playlists', toItems.playlists(items).slice(0, FOUND)],
      ['Pluma.Music.Tracks', items.tracks.map(toItems.track)]
    ] as [LangPackKey, MusicItem[]][]).filter(([, items]) => items.length);
  };
  return (
    <Show
      when={found.data()}
      fallback={<Show when={found.error()} fallback={<Loading />}><LoadError error={found.error()} onRetry={found.reload} /></Show>}
    >
      <For each={groups()} fallback={<Empty text="Pluma.Music.NothingFound" />}>{([name, items]) => (
        <Section name={name} class={styles.section}>
          <For each={items}>{(item) => <PickerRow item={item} rows={props.rows} />}</For>
        </Section>
      )}</For>
    </Show>
  );
}

// --- A row ---

type RowActions = {
  selecting: () => boolean,
  /** The place of the item among the chosen, from 1; 0 for one that is not */
  numberOf: (item: MusicItem) => number,
  press: (item: MusicItem, e: MouseEvent) => void,
  select: (item: MusicItem) => void,
  timeOf: (track: Track) => number | undefined,
  isTiming: (track: Track) => boolean,
  setTiming: (track: Track, open: boolean) => void,
  setTime: (track: Track, time: number | undefined) => void
};

function getSubtitle({kind, item}: MusicItem): JSX.Element {
  switch(kind) {
    case 'track': return [item.performer, item.album].filter(Boolean).join(' • ');
    case 'album': return [item.performer, item.year].filter(Boolean).join(' • ');
    case 'playlist': return item.about || I18n.format('Pluma.Music.Tracks', true) + ': ' + item.tracks_count;
  }
}

/** `plain`: the track that plays now, whose timecode is chosen under it */
function PickerRow(props: {item: MusicItem, rows: RowActions, plain?: boolean}) {
  const {item, rows} = props;
  const track = item.kind === 'track' ? item.item : undefined;
  const number = () => rows.numberOf(item);
  const time = () => track && rows.timeOf(track);
  const isTiming = () => !!track && !props.plain && rows.isTiming(track);

  const attach = (el: HTMLElement) => {
    const listenerSetter = new ListenerSetter();
    onCleanup(() => listenerSetter.removeAll());
    if(IS_TOUCH_SUPPORTED) {
      attachContextMenuListener({
        element: el,
        listenerSetter,
        callback: (e) => {
          cancelEvent(e);
          rows.select(item);
        }
      });
      return;
    }

    const buttons: ButtonMenuItemOptionsVerifiable[] = [{
      icon: 'play_filled',
      text: 'Pluma.Music.Listen',
      onClick: () => void player.play([track]),
      verify: () => !!track && player.canPlay(track)
    }, {
      icon: 'schedule',
      text: 'Pluma.Music.SendFromMoment',
      onClick: () => rows.setTiming(track, true),
      verify: () => !!track && !props.plain && track.duration > 1
    }, {
      icon: 'select',
      text: 'Message.Context.Select',
      onClick: () => rows.select(item),
      verify: () => !number()
    }];
    createContextMenu({buttons, listenTo: el, listenerSetter});
  };

  return (
    <div class={styles.item} ref={attach}>
      <div
        class={classNames(styles.row, 'hover-effect')}
        role={rows.selecting() ? 'checkbox' : 'button'}
        aria-checked={rows.selecting() ? !!number() : undefined}
        tabIndex={TAB_INDEX}
        onClick={(e) => rows.press(item, e)}
        onKeyDown={(e) => {
          if(e.target !== e.currentTarget || (e.key !== 'Enter' && e.key !== ' ')) return;
          e.preventDefault();
          rows.press(item, e as any);
        }}
      >
        <Show when={rows.selecting()}>
          <span class={classNames(styles.check, number() && styles.checked)}>{number() || ''}</span>
        </Show>
        <Cover
          class={styles.cover}
          photo={item.item.cover}
          colors={getColorsOf(item.item.id)}
          size={40}
          circle={item.kind === 'track'}
          icon={item.kind === 'track' ? undefined : item.kind === 'album' ? 'data' : 'list'}
        />
        <div class={styles.names}>
          <div class={styles.title} dir="auto">{item.item.title}</div>
          <div class={styles.subtitle} dir="auto">{getSubtitle(item)}</div>
        </div>
        <Show when={track}>
          <Show when={!props.plain && track.duration > 1} fallback={<span class={styles.time}>{toHHMMSS(track.duration)}</span>}>
            <button
              type="button"
              class={classNames(styles.time, styles.timeButton, time() !== undefined && styles.timeChosen)}
              tabIndex={TAB_INDEX}
              aria-expanded={isTiming()}
              aria-label={I18n.format('Pluma.Music.SendFromMoment', true)}
              title={I18n.format('Pluma.Music.SendFromMoment', true)}
              onClick={(e) => {
                e.stopPropagation();
                rows.setTiming(track, !isTiming());
              }}
            >
              {toHHMMSS(time() ?? track.duration)}
            </button>
          </Show>
        </Show>
      </div>
      <Show when={isTiming()}>
        <Moment
          track={track}
          value={time() ?? 0}
          onChange={(value) => rows.setTime(track, value)}
          onRemove={() => {
            rows.setTiming(track, false);
            rows.setTime(track, undefined);
          }}
        />
      </Show>
    </div>
  );
}

/** The line of a row's timecode; what is heard from it ends with it */
function Moment(props: {track: Track, value: number, onChange: (value: number) => void, onRemove: () => void}) {
  const preview: Preview = startPreview(props.track);
  onCleanup(preview.end);
  return (
    <div class={styles.moment}>
      <TimecodeLine track={props.track} value={props.value} preview={preview} onChange={props.onChange} />
      <ButtonIconTsx
        icon="close"
        class={styles.remove}
        tabIndex={TAB_INDEX}
        aria-label={I18n.format('Pluma.Music.RemoveMoment', true)}
        onClick={() => props.onRemove()}
      />
    </div>
  );
}
