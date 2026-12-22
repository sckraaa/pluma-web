import {createContext, JSX, onCleanup, onMount, ParentProps, Show, useContext} from 'solid-js';
import {Portal} from 'solid-js/web';
import {IconTsx} from '@components/iconTsx';
import LazyLoadQueue from '@components/lazyLoadQueue';
import {PreloaderTsx} from '@components/putPreloader';
import {useSuperTab} from '@components/solidJsTabs/superTabProvider';
import Modes from '@config/modes';
import classNames from '@helpers/string/classNames';
import {i18n, LangPackKey} from '@lib/langPack';
import {getLoadErrorKey} from '@components/plumaMusic/errors';
import {useLibraryIds} from '@components/plumaMusic/library';
import PlayerBar from '@components/plumaMusic/playerBar';
import {
  AlbumStub,
  AppPlumaMusicArtistTab,
  AppPlumaMusicCollectionTab,
  AppPlumaMusicLibraryTab,
  ArtistStub,
  Collection,
  LibraryPart
} from '@components/plumaMusic/tabs';
import styles from '@components/plumaMusic/music.module.scss';

/** Focusable like upstream's own buttons: only with the keyboard layer on */
export const TAB_INDEX = Modes.a11y ? 0 : -1;

const LazyLoadContext = createContext<LazyLoadQueue>();
export const useLazyLoadQueue = () => useContext(LazyLoadContext);

/** What every tab of the section has: its look, the queue of covers and the player at the bottom */
export function MusicScreen(props: ParentProps<{onScrolledBottom?: () => void}>) {
  const [tab] = useSuperTab();
  const lazyLoadQueue = new LazyLoadQueue();
  onCleanup(() => lazyLoadQueue.clear());
  useLibraryIds();

  tab.container.classList.add(styles.tab);
  onMount(() => {
    tab.scrollable.onScrolledBottom = () => props.onScrolledBottom?.();
  });

  return (
    <LazyLoadContext.Provider value={lazyLoadQueue}>
      <div class={styles.screen}>{props.children}</div>
      <Portal mount={tab.content} ref={(el) => el.classList.add(styles.barPlace)}>
        <PlayerBar />
      </Portal>
    </LazyLoadContext.Provider>
  );
}

/** Where the screens of the section lead: each opens over the one before, and Back returns */
export function useMusicNavigation() {
  const [tab] = useSuperTab();
  const {slider} = tab;
  const openCollection = (collection: Collection) => {
    slider.createTab(AppPlumaMusicCollectionTab).open(collection);
  };

  return {
    openCollection,
    openAlbum: (album: AlbumStub) => openCollection({type: 'album', album}),
    openArtist: (artist: ArtistStub) => {
      slider.createTab(AppPlumaMusicArtistTab).open(artist);
    },
    openLibrary: (part: LibraryPart) => {
      slider.createTab(AppPlumaMusicLibraryTab).open(part);
    }
  };
}

export type MusicNavigation = ReturnType<typeof useMusicNavigation>;

export function Loading() {
  return <div class={styles.loading}><PreloaderTsx /></div>;
}

export function TextButton(props: {text: LangPackKey, onClick: () => void, class?: string}) {
  return (
    <button type="button" class={classNames(styles.textButton, props.class)} tabIndex={TAB_INDEX} onClick={() => props.onClick()}>
      {i18n(props.text)}
    </button>
  );
}

export function Placeholder(props: {icon: Icon, title: LangPackKey, text?: LangPackKey, children?: JSX.Element}) {
  return (
    <div class={styles.placeholder}>
      <IconTsx icon={props.icon} class={styles.placeholderIcon} />
      <div class={styles.placeholderTitle}>{i18n(props.title)}</div>
      <Show when={props.text}>
        <div class={styles.placeholderText}>{i18n(props.text)}</div>
      </Show>
      {props.children}
    </div>
  );
}

/** A screen or a page of a list that did not load, with the way to ask again */
export function LoadError(props: {error: unknown, onRetry: () => void}) {
  return (
    <div class={styles.placeholder} role="alert">
      <div class={styles.placeholderText}>{i18n(getLoadErrorKey(props.error))}</div>
      <TextButton text="Pluma.Music.Retry" onClick={props.onRetry} />
    </div>
  );
}
