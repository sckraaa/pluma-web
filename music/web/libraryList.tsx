import {createEffect, For, Match, on, onCleanup, onMount, Show, Switch, untrack} from 'solid-js';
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
import {DownloadListButton, PlayButtons} from '@components/plumaMusic/controls';
import {createListState, downloadOf, LIKED_PART, startDownload} from '@components/plumaMusic/downloaded';
import {libraryVersion} from '@components/plumaMusic/library';
import {createPaged} from '@components/plumaMusic/loading';
import {getColorsAt} from '@components/plumaMusic/palette';
import OwnCover from '@components/plumaMusic/ownCover';
import player from '@components/plumaMusic/player';
import {showNewPlaylist} from '@components/plumaMusic/playlistPopups';
import {Artists, EntityRow, TrackHead, TrackRow} from '@components/plumaMusic/rows';
import {LoadError, Loading, MusicScreen, Placeholder, TAB_INDEX, useMusicNavigation} from '@components/plumaMusic/screen';
import {isWide} from '@components/plumaMusic/shell';
import type {AppPlumaMusicLibraryTab} from '@components/plumaMusic/tabs';
import type {Album, Artist, MusicItems, Playlist, Track} from '@components/plumaMusic/types';
import {SkeletonRows} from '@components/plumaMusic/skeleton';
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

  // * of a kept list what was saved since it was downloaded comes too: it is at the beginning
  const kept = part === 'tracks' ? createListState(() => LIKED_PART) : undefined;
  let checked: Track[];
  createEffect(async() => {
    const state = kept?.(), shown = tracks();
    if(!state || state.isStopped || !shown.length || shown === checked) return;
    checked = shown;
    if(!shown.some((track) => player.canPlay(track) && !untrack(() => downloadOf(track.id)))) return;
    startDownload(shown.filter(player.canPlay), LIKED_PART);
  });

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
    <MusicScreen onScrolledBottom={list.loadMore} titled={part !== 'tracks' && part !== 'history'}>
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
          {/* playlists of the section's own: they have the head of one */}
          <Show when={list.loaded()}>
            <div class={styles.head}>
              <OwnCover name={part === 'tracks' ? 'liked' : 'recent'} class={styles.headCover} />
              <div class={styles.headInfo}>
                <h1 class={styles.headTitle}>{i18n(part === 'tracks' ? 'Pluma.Music.Liked' : 'Pluma.Music.Home.Recent')}</h1>
                <div class={styles.headDetail}>
                  <Show when={part === 'tracks' && list.count()}>{i18n('Pluma.Music.Tracks')}{': '}{list.count()}</Show>
                  <Show when={kept()?.waiting}>
                    {' · '}{i18n('Pluma.Music.Downloading')}{' '}{Math.floor(kept().done / kept().total * 100)}{' %'}
                  </Show>
                </div>
                <Show when={tracks().length}><PlayButtons tracks={tracks()} more={part === 'tracks' ? loadRestTracks : undefined} /></Show>
              </div>
              <div class={styles.headButtons}>
                <Show when={part === 'tracks' && tracks().length}>
                  <DownloadListButton tracks={tracks()} part={LIKED_PART} more={list.hasMore() ? loadRestTracks : undefined} />
                </Show>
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
        <Show when={list.loaded()} fallback={<SkeletonRows />}>
          <Show when={list.hasMore()}><Loading /></Show>
          <Show when={!list.items().length && part !== 'playlists'}>
            <Placeholder
              icon={part === 'history' ? 'recent' : 'reactions'}
              title="Pluma.Music.Empty"
              text={part === 'history' ? 'Pluma.Music.EmptyHistoryText' : part === 'tracks' ? 'Pluma.Music.LikedText' : 'Pluma.Music.EmptyLibraryText'}
            />
          </Show>
        </Show>
      </Show>
    </MusicScreen>
  );
}
