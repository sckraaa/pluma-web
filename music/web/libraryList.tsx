import {createEffect, For, Match, on, onCleanup, onMount, Show, Switch} from 'solid-js';
import ButtonMenuToggle from '@components/buttonMenuToggle';
import confirmationPopup from '@components/confirmationPopup';
import {IconTsx} from '@components/iconTsx';
import Row from '@components/rowTsx';
import {useSuperTab} from '@components/solidJsTabs/superTabProvider';
import {toastNew} from '@components/toast';
import {i18n} from '@lib/langPack';
import {logger} from '@lib/logger';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import rootScope from '@lib/rootScope';
import {AlbumCard} from '@components/plumaMusic/cards';
import {PlayButtons} from '@components/plumaMusic/controls';
import {libraryVersion} from '@components/plumaMusic/library';
import {createPaged} from '@components/plumaMusic/loading';
import {getColorsAt} from '@components/plumaMusic/palette';
import {showNewPlaylist} from '@components/plumaMusic/playlistPopups';
import {ArtistRow, EntityRow, TrackRow} from '@components/plumaMusic/rows';
import {LoadError, Loading, MusicScreen, Placeholder, useMusicNavigation} from '@components/plumaMusic/screen';
import type {AppPlumaMusicLibraryTab} from '@components/plumaMusic/tabs';
import type {Album, Artist, MusicItems, Playlist, Track} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/music.module.scss';

const log = logger('PLUMA-MUSIC-HISTORY');
type Item = Track | Album | Artist | Playlist;

async function clearHistory() {
  const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
  try {
    await confirmationPopup({
      titleLangKey: 'Pluma.Music.ClearHistory',
      descriptionLangKey: 'Pluma.Music.ClearHistoryText',
      button: {langKey: 'Clear', isDanger: true}
    });
  } catch(err) {
    return; // * the user thought better of it
  }

  try {
    await appPlumaMusicManager.clearHistory();
  } catch(err) {
    log.error('the history was not cleared', err);
    toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
  }
}

/** One list of the library, or the listening history */
export default function LibraryList() {
  const [tab] = useSuperTab<typeof AppPlumaMusicLibraryTab>();
  const navigation = useMusicNavigation();
  const part = tab.payload;

  const list = createPaged<Item>(async(offset) => {
    const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
    const items: MusicItems = part === 'history' ?
      await appPlumaMusicManager.getHistory(offset) :
      await appPlumaMusicManager.getLibrary(part, offset);
    return {items: part === 'history' ? items.tracks : items[part], count: items.count, next: items.nextOffset};
  });
  createEffect(on(libraryVersion, () => list.reload(), {defer: true}));
  const tracks = () => list.items() as Track[];
  const loadRestTracks = () => list.loadRest() as Promise<Track[]>;

  if(part === 'history') onMount(() => {
    const menu = ButtonMenuToggle({
      listenerSetter: tab.listenerSetter,
      direction: 'bottom-left',
      buttonOptions: {ariaLabel: 'MultiAccount.More'},
      buttons: [{
        icon: 'delete',
        text: 'Pluma.Music.ClearHistory',
        danger: true,
        onClick: clearHistory,
        verify: () => !!list.items().length
      }]
    });
    tab.header.append(menu);
    onCleanup(() => menu.remove());
  });

  return (
    <MusicScreen onScrolledBottom={list.loadMore}>
      <Switch>
        <Match when={part === 'playlists'}>
          <Row class={styles.row} clickable={() => showNewPlaylist()}>
            <Row.Media class={styles.rowMedia}><div class={styles.addCover}><IconTsx icon="plus" /></div></Row.Media>
            <Row.Title class={styles.addTitle}>{i18n('Pluma.Music.NewPlaylist')}</Row.Title>
          </Row>
          <For each={list.items() as Playlist[]}>{(playlist, index) => (
            <EntityRow
              title={playlist.title}
              subtitle={playlist.about || i18n(playlist.pFlags.creator ? 'Pluma.Music.YourPlaylist' : 'Pluma.Music.Playlist')}
              photo={playlist.cover}
              colors={getColorsAt('playlists', index())}
              onClick={() => navigation.openCollection({type: 'playlist', playlist})}
            />
          )}</For>
        </Match>
        <Match when={part === 'artists'}>
          <For each={list.items() as Artist[]}>{(artist) => <ArtistRow artist={artist} />}</For>
        </Match>
        <Match when={part === 'albums'}>
          <div class={styles.grid}>
            <For each={list.items() as Album[]}>{(album, index) => <AlbumCard album={album} place={index()} wide />}</For>
          </div>
        </Match>
        <Match when={part === 'tracks' || part === 'history'}>
          <Show when={part === 'tracks' && tracks().length}>
            <PlayButtons tracks={tracks()} more={loadRestTracks} />
          </Show>
          <For each={tracks()}>{(track, index) => (
            <TrackRow
              track={track}
              tracks={tracks()}
              index={index()}
              playOptions={part === 'tracks' ? {more: loadRestTracks} : undefined}
            />
          )}</For>
        </Match>
      </Switch>
      <Show when={!list.error()} fallback={<LoadError error={list.error()} onRetry={list.retry} />}>
        <Show when={list.loaded()} fallback={<Loading />}>
          <Show when={list.hasMore()}><Loading /></Show>
          <Show when={!list.items().length && part !== 'playlists'}>
            <Placeholder
              icon={part === 'history' ? 'recent' : 'reactions'}
              title="Pluma.Music.Empty"
              text={part === 'history' ? 'Pluma.Music.EmptyHistoryText' : 'Pluma.Music.EmptyLibraryText'}
            />
          </Show>
        </Show>
      </Show>
    </MusicScreen>
  );
}
