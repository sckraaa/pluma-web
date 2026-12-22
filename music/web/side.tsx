/* The left column of a wide window while the music is open: the search, the sections and the playlists */

import {createEffect, For, JSX, on, onCleanup, Show} from 'solid-js';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import {IconTsx} from '@components/iconTsx';
import InputSearch from '@components/inputSearch';
import classNames from '@helpers/string/classNames';
import I18n, {i18n, LangPackKey} from '@lib/langPack';
import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';
import rootScope from '@lib/rootScope';
import Cover from '@components/plumaMusic/cover';
import {libraryVersion} from '@components/plumaMusic/library';
import {createPaged} from '@components/plumaMusic/loading';
import {getColorsAt} from '@components/plumaMusic/palette';
import {showNewPlaylist} from '@components/plumaMusic/playlistPopups';
import {LoadError, TAB_INDEX} from '@components/plumaMusic/screen';
import {
  closePagesBetween, MusicTab, openPages, query, setQuery, setQueryChosen, topPage, View, view
} from '@components/plumaMusic/shell';
import {
  AppPlumaMusicCollectionTab, AppPlumaMusicDownloadsTab, AppPlumaMusicLibraryTab, AppPlumaMusicTab, Collection, LibraryPart
} from '@components/plumaMusic/tabs';
import type {Playlist} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/music.module.scss';

/** The search field: the first page has one in a narrow window and the left column in a wide one, over the same query */
export function createSearchField(placeholder: LangPackKey, onEnter: (value: string) => void, onFocus?: () => void) {
  const input = new InputSearch({
    placeholder,
    onChange: (value) => {
      if(value === query()) return;
      setQueryChosen(false);
      setQuery(value);
      // * the field may have kept the focus while a page was opened over what it found
      onFocus?.();
    },
    onEnter: () => onEnter(input.input.value),
    onFocusChange: (isFocused) => isFocused && onFocus?.()
  });
  createEffect(on(query, (value) => {
    if(input.input.value !== value) input.inputField.setValueSilently(value);
  }));
  onCleanup(() => input.remove());
  return input;
}

/** The section a page belongs to: the nearest of it and of those under it that the column has */
function getChosen(pages: MusicTab[]): View | 'tracks' | `playlist${string}` {
  for(const page of [...pages].reverse()) {
    if(page instanceof AppPlumaMusicCollectionTab) {
      const collection = page.payload as Collection;
      if(collection.type === 'playlist') return `playlist${collection.playlist.id}`;
    } else if(page instanceof AppPlumaMusicLibraryTab) {
      return page.payload as LibraryPart === 'tracks' ? 'tracks' : 'library';
    } else if(page instanceof AppPlumaMusicDownloadsTab) {
      return 'library';
    } else if(page instanceof AppPlumaMusicTab) {
      return view();
    }
  }
}

function HomeIcon() {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M4 10.6 12 4l8 6.6V19a1.6 1.6 0 0 1-1.6 1.6H15v-5.4a1 1 0 0 0-1-1h-4a1 1 0 0 0-1 1v5.4H5.6A1.6 1.6 0 0 1 4 19z" />
    </svg>
  );
}

function LibraryIcon() {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M8 3.5h8M6 6.5h12M6.6 9.5h10.8A2.1 2.1 0 0 1 19.5 11.6v6.8a2.1 2.1 0 0 1-2.1 2.1H6.6a2.1 2.1 0 0 1-2.1-2.1v-6.8A2.1 2.1 0 0 1 6.6 9.5z" />
      <path d="M11.2 17.3v-4.6l3-.7v4.4" />
      <circle cx="10.1" cy="17.3" r="1.1" />
      <circle cx="13.1" cy="16.4" r="1.1" />
    </svg>
  );
}

export default function Side(props: {onView: (view: View) => void, onSearch: (value: string) => void}) {
  const chosen = () => getChosen(openPages());
  const list = createPaged<Playlist>(async(offset) => {
    const items = await rootScope.managers.appPlumaMusicManager.getLibrary('playlists', offset);
    return {items: items.playlists, count: items.count, next: items.nextOffset};
  });
  createEffect(on(libraryVersion, () => list.reload(), {defer: true}));

  const input = createSearchField('Search', props.onSearch, () => props.onView('search'));

  /** Opens a page in the place of the ones that are open: the column chooses, and does not go deeper */
  const openPage = async(open: () => Promise<unknown>) => {
    await open();
    closePagesBetween();
  };
  const {slider} = topPage();
  const openPlaylist = (playlist: Playlist) => {
    if(chosen() === `playlist${playlist.id}`) return;
    openPage(() => slider.createTab(AppPlumaMusicCollectionTab).open({type: 'playlist', playlist}));
  };

  return (
    <nav class={styles.side} aria-label={I18n.format('Pluma.Music.Title', true)}>
      <div class={styles.sideSearch}>{input.container}</div>
      <div class={styles.sideViews}>
        <SideView title="Pluma.Music.Main" isOn={chosen() === 'home'} onClick={() => props.onView('home')}><HomeIcon /></SideView>
        <SideView title="Pluma.Music.Library" isOn={chosen() === 'library'} onClick={() => props.onView('library')}><LibraryIcon /></SideView>
      </div>
      <div class={styles.sideHead}>
        <span class={styles.sideTitle}>{i18n('Pluma.Music.Playlists')}</span>
        <button
          type="button"
          class={styles.sideAdd}
          tabIndex={TAB_INDEX}
          aria-label={I18n.format('Pluma.Music.NewPlaylist', true)}
          title={I18n.format('Pluma.Music.NewPlaylist', true)}
          onClick={() => showNewPlaylist()}
        >
          <IconTsx icon="plus" />
        </button>
      </div>
      <div
        class={classNames(styles.sideList, 'scrollable', 'scrollable-y')}
        onScroll={({currentTarget: {scrollTop, scrollHeight, clientHeight}}) => {
          if(scrollHeight - scrollTop - clientHeight < 200) list.loadMore();
        }}
      >
        <SideRow
          title={i18n('Pluma.Music.FavoriteTracks')}
          text={i18n('Pluma.Music.FavoriteTracksAbout')}
          isOn={chosen() === 'tracks'}
          cover={<FavoriteCover />}
          onClick={() => chosen() !== 'tracks' && openPage(() => slider.createTab(AppPlumaMusicLibraryTab).open('tracks'))}
        />
        <For each={list.items()}>{(playlist, index) => (
          <SideRow
            title={playlist.title}
            text={<>{i18n('Pluma.Music.Tracks')}{': '}{playlist.tracks_count}</>}
            isOn={chosen() === `playlist${playlist.id}`}
            cover={<Cover photo={playlist.cover} colors={getColorsAt('playlists', index())} size={36} />}
            onClick={() => openPlaylist(playlist)}
          />
        )}</For>
        <Show when={list.error()}><LoadError error={list.error()} onRetry={list.retry} /></Show>
      </div>
      <ButtonIconTsx
        icon="message"
        class={styles.sideChats}
        tabIndex={TAB_INDEX}
        aria-label={I18n.format('FilterChats', true)}
        title={I18n.format('FilterChats', true)}
        onClick={() => hotReloadGuard.appSidebarLeft.closeEverythingInside()}
      />
    </nav>
  );
}

function SideView(props: {title: LangPackKey, isOn: boolean, children: JSX.Element, onClick: () => void}) {
  return (
    <button
      type="button"
      class={classNames(styles.sideView, props.isOn && styles.sideOn)}
      tabIndex={TAB_INDEX}
      aria-current={props.isOn ? 'page' : undefined}
      onClick={() => props.onClick()}
    >
      {props.children}
      <span>{i18n(props.title)}</span>
    </button>
  );
}

function SideRow(props: {title: JSX.Element, text: JSX.Element, cover: JSX.Element, isOn: boolean, onClick: () => void}) {
  return (
    <button
      type="button"
      class={classNames(styles.sideRow, props.isOn && styles.sideOn)}
      tabIndex={TAB_INDEX}
      aria-current={props.isOn ? 'page' : undefined}
      onClick={() => props.onClick()}
    >
      {props.cover}
      <span class={styles.sideNames}>
        <span class={styles.sideName} dir="auto">{props.title}</span>
        <span class={styles.sideText} dir="auto">{props.text}</span>
      </span>
    </button>
  );
}

/** The cover of the saved tracks, which are a playlist of their own */
export function FavoriteCover(props: {class?: string}) {
  return <div class={classNames(styles.cover, styles.favoriteCover, props.class)} aria-hidden="true"><IconTsx icon="reactions_filled" class={styles.coverIcon} /></div>;
}
