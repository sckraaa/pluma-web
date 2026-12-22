import {createEffect, For, Match, on, onCleanup, onMount, Show, Switch} from 'solid-js';
import ButtonMenuToggle from '@components/buttonMenuToggle';
import confirmationPopup from '@components/confirmationPopup';
import {IconTsx} from '@components/iconTsx';
import Row from '@components/rowTsx';
import {useSuperTab} from '@components/solidJsTabs/superTabProvider';
import {toastNew} from '@components/toast';
import classNames from '@helpers/string/classNames';
import {i18n} from '@lib/langPack';
import {logger} from '@lib/logger';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import rootScope from '@lib/rootScope';
import {AlbumCard, PlaylistCard} from '@components/plumaMusic/cards';
import {PlayButtons} from '@components/plumaMusic/controls';
import {libraryVersion} from '@components/plumaMusic/library';
import {createPaged} from '@components/plumaMusic/loading';
import {getColorsAt} from '@components/plumaMusic/palette';
import {showNewPlaylist} from '@components/plumaMusic/playlistPopups';
import {Artists, EntityRow, TrackHead, TrackRow} from '@components/plumaMusic/rows';
import {LoadError, Loading, MusicScreen, Placeholder, TAB_INDEX, useMusicNavigation} from '@components/plumaMusic/screen';
import {isWide} from '@components/plumaMusic/shell';
import {FavoriteCover} from '@components/plumaMusic/side';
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
    <MusicScreen onScrolledBottom={list.loadMore} titled={part !== 'tracks'}>
      <Switch>
        <Match when={part === 'playlists'}>
          <Show
            when={isWide()}
            fallback={
              <>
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
              </>
            }
          >
            <div class={styles.grid}>
              <button type="button" class={classNames(styles.card, styles.cardWide)} tabIndex={TAB_INDEX} onClick={() => showNewPlaylist()}>
                <div class={classNames(styles.cardCover, styles.newCover)}><IconTsx icon="plus" /></div>
                <div class={styles.cardTitle}>{i18n('Pluma.Music.NewPlaylist')}</div>
              </button>
              <For each={list.items() as Playlist[]}>{(playlist, index) => <PlaylistCard playlist={playlist} place={index()} wide />}</For>
            </div>
          </Show>
        </Match>
        <Match when={part === 'artists'}>
          <Artists list={list.items() as Artist[]} />
        </Match>
        <Match when={part === 'albums'}>
          <div class={styles.grid}>
            <For each={list.items() as Album[]}>{(album, index) => <AlbumCard album={album} place={index()} wide />}</For>
          </div>
        </Match>
        <Match when={part === 'tracks' || part === 'history'}>
          <Show when={part === 'tracks'}>
            {/* a playlist of its own in the left column has the head of one */}
            <div class={classNames(styles.head, styles.favorite)}>
              <FavoriteCover class={styles.headCover} />
              <div class={styles.headInfo}>
                <h1 class={styles.headTitle}>{i18n('Pluma.Music.FavoriteTracks')}</h1>
                <div class={styles.headAbout}>{i18n('Pluma.Music.FavoriteTracksAbout')}</div>
                <div class={styles.headDetail}>
                  <Show when={list.count()}>{i18n('Pluma.Music.Tracks')}{': '}{list.count()}</Show>
                </div>
                <Show when={tracks().length}><PlayButtons tracks={tracks()} more={loadRestTracks} /></Show>
              </div>
            </div>
          </Show>
          <Show when={tracks().length}><TrackHead /></Show>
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
