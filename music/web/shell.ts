/*
 * What the section is on a wide window: its sections stand in the left column, in the place of the
 * list of chats, and its pages where the chats open. The pages are the same tabs of the left sidebar
 * as in a narrow window, only drawn on the right (music.module.scss): resizing loses nothing.
 */

import {createEffect, createMemo, createRoot, createSignal, on, untrack} from 'solid-js';
import type SliderSuperTab from '@components/sliderTab';
import type {SliderSuperTabConstructable} from '@components/sliderTab';
import idleController from '@helpers/idleController';
import mediaSizes, {ScreenSize, useMediaSizes} from '@helpers/mediaSizes';
import noop from '@helpers/noop';
import {APP_TABS, LEFT_COLUMN_ACTIVE_CLASSNAME} from '@lib/appColumns';
import apiManagerProxy from '@lib/apiManagerProxy';
import rootScope from '@lib/rootScope';
import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';
import {Places} from '@components/plumaMusic/places';
import type {MusicFilter} from '@components/plumaMusic/types';

export type View = 'home' | 'library' | 'search';
export type Scope = Extract<MusicFilter, 'all' | 'tracks' | 'albums' | 'artists'>;
export type MusicTab = SliderSuperTab & {payload?: unknown};
type Page = {ctor: SliderSuperTabConstructable<MusicTab>, payload: unknown};
type Entry = {tab: MusicTab, scroll: number};

const {
  stack, setStack, view, setView, query, setQuery, isQueryChosen, setQueryChosen, scope, setScope, coversChats
} = createRoot(() => {
  const [stack, setStack] = createSignal<Entry[]>([]);
  const [view, setView] = createSignal<View>('home');
  const [query, setQuery] = createSignal('');
  /** The query was chosen, not still being typed: nothing is suggested for it */
  const [isQueryChosen, setQueryChosen] = createSignal(false);
  const [scope, setScope] = createSignal<Scope>('all');
  const coversChats = createMemo(() => !!stack().length && isWide());

  // * the chat under the music is out of sight: what arrives in it is not read, and is notified of
  let release: () => void;
  createEffect(on(coversChats, (covers) => {
    document.body.classList.toggle('is-music-shown', covers);
    if(covers) {
      release = idleController.holdFocus();
      apiManagerProxy.updateTabState('chatPeerIds', []);
    } else {
      release();
      apiManagerProxy.updateTabState('chatPeerIds', hotReloadGuard.appImManager.chats.map(({peerId}) => peerId).filter(Boolean));
    }
  }, {defer: true}));

  return {stack, setStack, view, setView, query, setQuery, isQueryChosen, setQueryChosen, scope, setScope, coversChats};
});

/** What the first page shows; it stays when the section is closed */
export {view, setView, query, setQuery, isQueryChosen, setQueryChosen, scope, setScope};
export const viewOffsets: Partial<Record<View, number>> = {};

/** The section has the window: its sections on the left, its pages over the chats; reactive */
export {coversChats};

/** Reactive */
export function isWide() {
  return useMediaSizes().activeScreen === ScreenSize.large;
}

const places = new Places<Page>();
const scrolls = new WeakMap<MusicTab, number>();

/** The page in front; under it, the ones Back leads to */
export const openPages = () => stack().map(({tab}) => tab);
export const topPage = () => stack()[stack().length - 1]?.tab;

export function addPage(tab: MusicTab) {
  const entry: Entry = {tab, scroll: scrolls.get(tab) ?? 0};
  setStack((stack) => [...stack, entry]);
  // * a page under another has no place of its own to tell
  tab.scrollable.container.addEventListener('scroll', ({currentTarget}) => {
    const {scrollTop, clientHeight} = currentTarget as HTMLElement;
    if(clientHeight) entry.scroll = scrollTop;
  }, {passive: true});
}

export function removePage(tab: MusicTab) {
  const open = untrack(stack);
  const left = open.filter((entry) => entry.tab !== tab);
  if(left.length === open.length) return;
  places.close(open.map(({tab, scroll}) => ({
    page: {ctor: tab.constructor as SliderSuperTabConstructable<MusicTab>, payload: tab.payload},
    scroll
  })), left.length);
  setStack(left);
}

/** Opens the pages the section was left at; false when it was not open before */
export async function reopenPages() {
  const kept = places.take();
  for(const {page: {ctor, payload}, scroll} of kept) {
    const tab = hotReloadGuard.appSidebarLeft.createTab(ctor);
    scrolls.set(tab, scroll);
    await tab.open(payload);
  }

  return !!kept.length;
}

/** Another page of the section is asked for: the place it was left at is no longer wanted */
export function forgetPages() {
  places.take();
}

/**
 * Brings the page to where it was left. What it shows comes by parts, so it goes down as they come,
 * until it is there or the user scrolls it. Answers what stops it.
 */
export function restoreScroll(tab: MusicTab, content: HTMLElement): () => void {
  const wanted = scrolls.get(tab);
  if(!wanted) return noop;
  const {container} = tab.scrollable;
  const events = ['wheel', 'pointerdown', 'keydown'] as const;
  const stop = () => {
    clearTimeout(timer);
    observer.disconnect();
    events.forEach((event) => container.removeEventListener(event, stop));
  };
  const observer = new ResizeObserver(() => {
    if(!container.clientHeight) return;
    container.scrollTop = wanted;
    if(container.scrollTop >= wanted - 1) stop();
  });
  const timer = window.setTimeout(stop, 15e3);
  events.forEach((event) => container.addEventListener(event, stop, {passive: true}));
  observer.observe(content);
  return stop;
}

/** One that is leaving already stays in the stack until it is gone: closed twice, it takes the way back of what is over it */
function closePages(pages: ReturnType<typeof stack>) {
  [...pages].reverse().forEach(({tab}) => tab.slider.getHistory().includes(tab) && tab.close());
}

/** Closes the pages of the section and leaves what else is open in the left column */
export function closeMusic() {
  closePages(untrack(stack));
}

/** A chat is opened: on a wide window it takes its place back, and the music goes on */
export function leaveForChat() {
  if(untrack(coversChats)) closeMusic();
}

/** Closes what lies between the first page and the one in front: a section was chosen on the left */
export function closePagesBetween() {
  closePages(untrack(stack).slice(1, -1));
}

/** What of the app's own (settings) is open over the section goes first; false when it asks to stay */
export async function closeOverMusic() {
  const top = untrack(topPage);
  if(!top || top.slider.getHistory()[top.slider.getHistory().length - 1] === top) return true;
  return top.slider.closeTabsUntilTab(top);
}

mediaSizes.addEventListener('changeScreen', (from, to) => {
  if(!untrack(stack).length) return;
  if(from === ScreenSize.large) {
    // * one column is left, and it was the music that was looked at
    hotReloadGuard.appImManager.selectTab(APP_TABS.CHATLIST);
  } else if(to === ScreenSize.large && !document.body.classList.contains(LEFT_COLUMN_ACTIVE_CLASSNAME)) {
    // * a chat was in front, and it stays there
    closeMusic();
  }
});

rootScope.addEventListener('account_switched', () => {
  places.forget();
  setView('home');
  setQuery('');
  setQueryChosen(false);
  setScope('all');
  Object.keys(viewOffsets).forEach((view) => delete viewOffsets[view as View]);
});
