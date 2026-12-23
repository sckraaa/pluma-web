import {createEffect, For, on, Show} from 'solid-js';
import Row from '@components/rowTsx';
import {i18n} from '@lib/langPack';
import rootScope from '@lib/rootScope';
import {AlbumCard, OwnCard, PlaylistCard, ShelfTitle} from '@components/plumaMusic/cards';
import {libraryVersion} from '@components/plumaMusic/library';
import {createLoad} from '@components/plumaMusic/loading';
import {LoadError, Placeholder, TextButton, useMusicNavigation} from '@components/plumaMusic/screen';
import {LIBRARY_TITLES, LibraryPart} from '@components/plumaMusic/tabs';
import type {MusicItems} from '@components/plumaMusic/types';
import {SkeletonShelves} from '@components/plumaMusic/skeleton';
import styles from '@components/plumaMusic/music.module.scss';

const PARTS: [LibraryPart, Icon][] = [
  ['playlists', 'list_bulleted'],
  ['artists', 'user'],
  ['albums', 'data']
];

/** The library: its lists, the playlists of the section's own, then what was added last */
export default function Library(props: {onSearch: () => void}) {
  const navigation = useMusicNavigation();
  const added = createLoad<MusicItems>(() => rootScope.managers.appPlumaMusicManager.getLibrary('all'));
  createEffect(on(libraryVersion, () => added.reload(), {defer: true}));

  const isEmpty = () => {
    const {tracks, albums, artists, playlists} = added.data();
    return !tracks.length && !albums.length && !artists.length && !playlists.length;
  };

  return (
    <>
      <div class={styles.parts}>
        <For each={PARTS}>{([part, icon]) => (
          <Row class={styles.part} clickable={() => navigation.openLibrary(part)}>
            <Row.Icon icon={icon} noBackground class={styles.partIcon} />
            <Row.Title class={styles.partTitle}>{i18n(LIBRARY_TITLES[part])}</Row.Title>
          </Row>
        )}</For>
      </div>
      <div class={styles.own}>
        <OwnCard name="liked" title="Pluma.Music.Liked" onClick={() => navigation.openLibrary('tracks')} />
        <OwnCard name="recent" title="Pluma.Music.Home.Recent" onClick={() => navigation.openLibrary('history')} />
        <OwnCard name="downloads" title="Pluma.Music.Downloaded" onClick={() => navigation.openDownloads()} />
      </div>
      <div class={styles.parts}>
        <Row class={styles.part} clickable={() => navigation.openTransfer()}>
          <Row.Icon icon="download" noBackground class={styles.partIcon} />
          <Row.Title class={styles.partTitle}>{i18n('Pluma.Music.TransferFrom')}</Row.Title>
        </Row>
      </div>
      <Show
        when={added.data()}
        fallback={
          <Show when={added.error()} fallback={<SkeletonShelves />}>
            <LoadError error={added.error()} onRetry={added.reload} />
          </Show>
        }
      >
        <Show when={isEmpty()}>
          <Placeholder icon="reactions" title="Pluma.Music.Empty" text="Pluma.Music.EmptyLibraryText">
            <TextButton text="Search" onClick={props.onSearch} />
          </Placeholder>
        </Show>
        <Show when={added.data().albums.length + added.data().playlists.length}>
          <ShelfTitle title="Pluma.Music.RecentlyAdded" />
          <div class={styles.grid}>
            <For each={added.data().playlists}>{(playlist, index) => <PlaylistCard playlist={playlist} place={index()} wide />}</For>
            <For each={added.data().albums}>{(album, index) => (
              <AlbumCard album={album} place={added.data().playlists.length + index()} wide />
            )}</For>
          </div>
        </Show>
      </Show>
    </>
  );
}
