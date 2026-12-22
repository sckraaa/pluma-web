import {createSignal, onCleanup, onMount, Show} from 'solid-js';
import {avatarNew} from '@components/avatarNew';
import ButtonIcon from '@components/buttonIcon';
import {useSuperTab} from '@components/solidJsTabs/superTabProvider';
import {AppSettingsTab} from '@components/solidJsTabs/tabs';
import {render} from 'solid-js/web';
import {attachClickEvent} from '@helpers/dom/clickEvent';
import createMiddleware from '@helpers/solid/createMiddleware';
import classNames from '@helpers/string/classNames';
import I18n, {i18n} from '@lib/langPack';
import rootScope from '@lib/rootScope';
import Home, {createHomeLoad} from '@components/plumaMusic/home';
import Library from '@components/plumaMusic/libraryView';
import {forgetLibraryIds} from '@components/plumaMusic/library';
import {MusicScreen, TAB_INDEX} from '@components/plumaMusic/screen';
import Search from '@components/plumaMusic/search';
import type {AppPlumaMusicTab} from '@components/plumaMusic/tabs';
import styles from '@components/plumaMusic/music.module.scss';

type View = 'home' | 'library' | 'search';
const VIEWS = {home: 'Pluma.Music.Main', library: 'Pluma.Music.Library'} as const;

/** The tab of the section: home, the library and the search under one header with the profile */
export default function MusicRoot() {
  const [tab] = useSuperTab<typeof AppPlumaMusicTab>();
  const [view, setView] = createSignal<View>('home');
  // * a screen is made when it is first opened and stays, with its place in the list
  const [opened, setOpened] = createSignal<View[]>(['home']);
  const offsets: Partial<Record<View, number>> = {};
  const home = createHomeLoad();
  const scrollElement = tab.scrollable.container;

  const show = (next: View) => {
    offsets[view()] = scrollElement.scrollTop;
    setOpened((opened) => opened.includes(next) ? opened : [...opened, next]);
    setView(next);
    scrollElement.scrollTop = offsets[next] ?? 0;
  };

  const middleware = createMiddleware().get();
  onMount(() => {
    const switcher = document.createElement('div');
    switcher.classList.add(styles.switcher);
    const dispose = render(() => <Switcher view={view()} onChange={show} />, switcher);
    onCleanup(dispose);
    tab.title.replaceWith(switcher);

    const search = ButtonIcon('search', {ariaLabel: 'Search'});
    attachClickEvent(search, () => show(view() === 'search' ? 'home' : 'search'), {listenerSetter: tab.listenerSetter});

    // * the user's own profile is the head of Settings in this app; Back returns to the music
    const profile = document.createElement('button');
    profile.type = 'button';
    profile.classList.add(styles.profile);
    profile.tabIndex = TAB_INDEX;
    profile.setAttribute('aria-label', I18n.format('Pluma.Music.MyProfile', true));
    profile.append(avatarNew({middleware, peerId: rootScope.myId, size: 36}).node);
    attachClickEvent(profile, () => {
      tab.slider.createTab(AppSettingsTab).open();
    }, {listenerSetter: tab.listenerSetter});

    tab.header.append(search, profile);
  });

  onCleanup(forgetLibraryIds);

  const isOpened = (name: View) => opened().includes(name);
  return (
    <MusicScreen>
      <div classList={{hide: view() !== 'home'}}><Home load={home} /></div>
      <Show when={isOpened('library')}>
        <div classList={{hide: view() !== 'library'}}><Library onSearch={() => show('search')} /></div>
      </Show>
      <Show when={isOpened('search')}>
        <div classList={{hide: view() !== 'search'}}>
          <Search sections={home.data()} scrollElement={scrollElement} visible={view() === 'search'} />
        </div>
      </Show>
    </MusicScreen>
  );
}

function Switcher(props: {view: View, onChange: (view: View) => void}) {
  return (
    <div class={styles.switch} role="group" aria-label={I18n.format('Pluma.Music.Title', true)}>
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
