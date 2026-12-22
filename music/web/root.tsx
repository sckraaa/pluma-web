import {createEffect, createSignal, on, onCleanup, onMount, Show, untrack} from 'solid-js';
import {Portal, render} from 'solid-js/web';
import ButtonIcon from '@components/buttonIcon';
import {useSuperTab} from '@components/solidJsTabs/superTabProvider';
import {attachClickEvent} from '@helpers/dom/clickEvent';
import classNames from '@helpers/string/classNames';
import I18n, {i18n} from '@lib/langPack';
import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';
import Home, {createHomeLoad} from '@components/plumaMusic/home';
import Library from '@components/plumaMusic/libraryView';
import {forgetLibraryIds} from '@components/plumaMusic/library';
import {MusicScreen, TAB_INDEX} from '@components/plumaMusic/screen';
import Search, {useRecentSearches} from '@components/plumaMusic/search';
import {coversChats, leaveForChat, setQuery, setQueryChosen, setView, View, view, viewOffsets} from '@components/plumaMusic/shell';
import Side from '@components/plumaMusic/side';
import type {AppPlumaMusicTab} from '@components/plumaMusic/tabs';
import styles from '@components/plumaMusic/music.module.scss';

const VIEWS = {home: 'Pluma.Music.Main', library: 'Pluma.Music.Library', search: 'Search'} as const;

/** The first page of the section: home, the library and the search under one header with the profile */
export default function MusicRoot() {
  const [tab] = useSuperTab<typeof AppPlumaMusicTab>();
  // * a screen is made when it is first opened and stays, with its place in the list
  const [opened, setOpened] = createSignal<View[]>([untrack(view)]);
  createEffect(on(view, (view) => setOpened((opened) => opened.includes(view) ? opened : [...opened, view])));
  const home = createHomeLoad();
  const recent = useRecentSearches();
  const scrollElement = tab.scrollable.container;

  const show = (next: View) => {
    if(next === view()) return;
    viewOffsets[view()] = scrollElement.scrollTop;
    setView(next);
    scrollElement.scrollTop = viewOffsets[next] ?? 0;
  };

  /** From the left column: the first page comes to the front with it, and pressed again goes to its top */
  const choose = async(next: View) => {
    const {slider} = tab;
    if(slider.getHistory()[slider.getHistory().length - 1] !== tab) {
      show(next);
      await slider.closeTabsUntilTab(tab);
    } else if(next === view() && next !== 'search') {
      scrollElement.scrollTo({top: 0, behavior: 'smooth'});
    } else {
      show(next);
    }
  };

  onMount(() => {
    const switcher = document.createElement('div');
    switcher.classList.add(styles.switcher);
    const dispose = render(() => (
      <>
        <Switcher view={view()} onChange={show} />
        <h1 class={styles.bigTitle}>{i18n(VIEWS[view()])}</h1>
      </>
    ), switcher);
    onCleanup(dispose);
    tab.title.replaceWith(switcher);

    const search = ButtonIcon('search', {ariaLabel: 'Search'});
    search.classList.add(styles.narrowOnly);
    attachClickEvent(search, () => show(view() === 'search' ? 'home' : 'search'), {listenerSetter: tab.listenerSetter});
    switcher.after(search);

    // * a chat opened from the music, or by a notification, takes its place back in a wide window
    const {appImManager} = hotReloadGuard;
    const onPeerChanged = ({peerId}: {peerId: PeerId}) => peerId && leaveForChat();
    appImManager.addEventListener('peer_changed', onPeerChanged);
    onCleanup(() => appImManager.removeEventListener('peer_changed', onPeerChanged));
  });

  tab.container.classList.add(styles.first);
  onCleanup(forgetLibraryIds);

  const isOpened = (name: View) => opened().includes(name);
  return (
    <MusicScreen>
      <Show when={isOpened('home')}>
        <div classList={{hide: view() !== 'home'}}><Home load={home} /></div>
      </Show>
      <Show when={isOpened('library')}>
        <div classList={{hide: view() !== 'library'}}><Library onSearch={() => show('search')} /></div>
      </Show>
      <Show when={isOpened('search')}>
        <div classList={{hide: view() !== 'search'}}>
          <Search sections={home.data()} scrollElement={scrollElement} visible={view() === 'search'} />
        </div>
      </Show>
      <Show when={coversChats()}>
        <Portal mount={hotReloadGuard.appSidebarLeft.sidebarEl} ref={(el) => el.classList.add(styles.sidePlace)}>
          <Side
            onView={choose}
            onSearch={(value) => {
              setQuery(value);
              setQueryChosen(true);
              value.trim() && recent.add(value.trim());
            }}
          />
        </Portal>
      </Show>
    </MusicScreen>
  );
}

function Switcher(props: {view: View, onChange: (view: View) => void}) {
  return (
    <div class={classNames(styles.switch, styles.narrowOnly)} role="group" aria-label={I18n.format('Pluma.Music.Title', true)}>
      {(['home', 'library'] as const).map((name) => (
        <button
          type="button"
          class={classNames(styles.switchItem, props.view === name && styles.switchItemOn)}
          tabIndex={TAB_INDEX}
          aria-pressed={props.view === name}
          onClick={() => props.onChange(name)}
        >
          {i18n(VIEWS[name])}
        </button>
      ))}
    </div>
  );
}
