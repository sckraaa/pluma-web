import {createContext, createEffect, JSX, onCleanup, onMount, ParentProps, Show, useContext} from 'solid-js';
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
import {restorePlace} from '@components/plumaMusic/player';
import PlayerBar from '@components/plumaMusic/playerBar';
import {appendProfile} from '@components/plumaMusic/profile';
import {addPage, closeOverMusic, removePage, restoreScroll, topPage} from '@components/plumaMusic/shell';
import {
  AlbumStub,
  AppPlumaMusicArtistPartTab,
  AppPlumaMusicArtistTab,
  AppPlumaMusicCollectionTab,
  AppPlumaMusicDownloadsTab,
  AppPlumaMusicLibraryTab,
  AppPlumaMusicTransferTab,
  ArtistPartPayload,
  ArtistStub,
  Collection,
  LibraryPart
} from '@components/plumaMusic/tabs';
import styles from '@components/plumaMusic/music.module.scss';

/** Focusable like upstream's own buttons: only with the keyboard layer on */
export const TAB_INDEX = Modes.a11y ? 0 : -1;

export const LazyLoadContext = createContext<LazyLoadQueue>();
export const useLazyLoadQueue = () => useContext(LazyLoadContext);

/** What every tab of the section has: its look, the queue of covers and the player at the bottom */
export function MusicScreen(props: ParentProps<{
  onScrolledBottom?: () => void,
  /** The page has no head of its own: a wide window shows its title large */
  titled?: boolean
}>) {
  let content!: HTMLDivElement;
  const [tab] = useSuperTab();
  const lazyLoadQueue = new LazyLoadQueue();
  onCleanup(() => lazyLoadQueue.clear());
  useLibraryIds();

  restorePlace();

  tab.container.classList.add(styles.tab);
  tab.container.classList.toggle(styles.titled, !!props.titled);
  addPage(tab);
  onCleanup(() => removePage(tab));
  // * the one in front stays on the right of a wide window, whatever is open in the left column
  createEffect(() => tab.container.classList.toggle(styles.top, topPage() === tab));
  onMount(() => {
    appendProfile(tab);
    tab.scrollable.onScrolledBottom = () => props.onScrolledBottom?.();
    onCleanup(restoreScroll(tab, content));
  });

  return (
    <LazyLoadContext.Provider value={lazyLoadQueue}>
      <div class={styles.screen} ref={content}>{props.children}</div>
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
  // * the settings open in the left column of a wide window are not what Back leads to from a page
  const open = async(open: () => unknown) => await closeOverMusic() && open();
  const openCollection = (collection: Collection) => {
    open(() => slider.createTab(AppPlumaMusicCollectionTab).open(collection));
  };

  return {
    openCollection,
    openAlbum: (album: AlbumStub) => openCollection({type: 'album', album}),
    openArtist: (artist: ArtistStub) => {
      open(() => slider.createTab(AppPlumaMusicArtistTab).open(artist));
    },
    openArtistPart: (part: ArtistPartPayload) => {
      open(() => slider.createTab(AppPlumaMusicArtistPartTab).open(part));
    },
    openDownloads: () => {
      open(() => slider.createTab(AppPlumaMusicDownloadsTab).open());
    },
    openTransfer: () => {
      open(() => slider.createTab(AppPlumaMusicTransferTab).open());
    },
    openLibrary: (part: LibraryPart) => {
      open(() => slider.createTab(AppPlumaMusicLibraryTab).open(part));
    }
  };
}

export type MusicNavigation = ReturnType<typeof useMusicNavigation>;
/** What the menus of a track need, inside the section and over a chat */
export type PlayerNavigation = Pick<MusicNavigation, 'openAlbum' | 'openArtist'>;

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
