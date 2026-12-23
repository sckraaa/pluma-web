import {createEffect, createMemo, createResource, createSignal, For, on, onCleanup, onMount, Show} from 'solid-js';
import ButtonIcon from '@components/buttonIcon';
import type {ButtonMenuItemOptionsVerifiable} from '@components/buttonMenu';
import ButtonMenuToggle from '@components/buttonMenuToggle';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import confirmationPopup from '@components/confirmationPopup';
import {useSuperTab} from '@components/solidJsTabs/superTabProvider';
import {toastNew} from '@components/toast';
import {attachClickEvent} from '@helpers/dom/clickEvent';
import {createSortableList} from '@helpers/solid/createSortableList';
import toHHMMSS from '@helpers/string/toHHMMSS';
import I18n, {i18n} from '@lib/langPack';
import {logger} from '@lib/logger';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import rootScope from '@lib/rootScope';
import {AlbumCard, Shelf} from '@components/plumaMusic/cards';
import {DownloadListButton, Heart, PlayButtons} from '@components/plumaMusic/controls';
import Cover from '@components/plumaMusic/cover';
import {getErrorType} from '@components/plumaMusic/errors';
import {isSaved, libraryVersion, toggleSaved} from '@components/plumaMusic/library';
import {createPaged, Page} from '@components/plumaMusic/loading';
import {getTracksMenu, startPlaylistRadio, startRadio} from '@components/plumaMusic/menus';
import {getColorsOf} from '@components/plumaMusic/palette';
import {choosePlaylistCover, resetPlaylistCover, showEditPlaylist} from '@components/plumaMusic/playlistPopups';
import {TrackHead, TrackRow} from '@components/plumaMusic/rows';
import {LoadError, Loading, MusicScreen, Placeholder, TAB_INDEX, useMusicNavigation} from '@components/plumaMusic/screen';
import {shareMusic} from '@components/plumaMusic/share';
import type {AlbumStub, AppPlumaMusicCollectionTab, ArtistStub} from '@components/plumaMusic/tabs';
import type {Album, MusicId, Playlist, Track} from '@components/plumaMusic/types';
import {SkeletonRows} from '@components/plumaMusic/skeleton';
import styles from '@components/plumaMusic/music.module.scss';

const log = logger('PLUMA-MUSIC-COLLECTION');
const COVER = 200;

/** An album, a playlist, a mix or a chart: its cover and names, the two buttons and the tracks */
export default function CollectionPage() {
  const [tab] = useSuperTab<typeof AppPlumaMusicCollectionTab>();
  const navigation = useMusicNavigation();
  const source = tab.payload;
  // * a page stays with the account it was opened in
  const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);

  // * what the place that led here knows of it is shown at once
  const [album, setAlbum] = createSignal<AlbumStub>(source.type === 'album' ? source.album : undefined);
  const [playlist, setPlaylist] = createSignal<Playlist>(source.type === 'playlist' ? source.playlist : undefined);

  const list = createPaged<Track>(async(offset): Promise<Page<Track>> => {
    switch(source.type) {
      case 'album': {
        const {album, tracks} = await appPlumaMusicManager.getAlbum(source.album.id);
        setAlbum(album);
        return {items: tracks, count: tracks.length};
      }

      case 'playlist': {
        const from = +offset;
        const page = await appPlumaMusicManager.getPlaylist(source.playlist, from);
        setPlaylist(page.playlist);
        const next = from + page.tracks.length;
        return {items: page.tracks, count: page.count, next: page.tracks.length && next < page.count ? '' + next : undefined};
      }

      case 'chart': {
        const page = await appPlumaMusicManager.getChart(source.chart.name, offset);
        return {items: page.tracks, count: page.count, next: page.nextOffset};
      }

      case 'mix':
        return {items: source.mix.tracks, count: source.mix.tracks.length};
    }
  });

  const isOwn = () => !!playlist()?.pFlags.creator;
  const [ordering, setOrdering] = createSignal(false);

  if(source.type === 'playlist') {
    createEffect(on(libraryVersion, () => {
      // * its order is being changed here: the answer to that comes with the last of the changes
      if(!ordering()) list.reload();
    }, {defer: true}));
    // * deleted meanwhile, here or on another device
    createEffect(() => {
      if(getErrorType(list.error()) === 'MUSIC_PLAYLIST_INVALID' && tab.slider.getHistory().includes(tab)) tab.close();
    });
  }

  const edit = async(change: Parameters<typeof appPlumaMusicManager.editPlaylist>[1], items: Track[]) => {
    const before = list.items();
    list.setItems(items);
    try {
      setPlaylist(await appPlumaMusicManager.editPlaylist(playlist(), change));
    } catch(err) {
      log.error('the playlist did not take the change', err);
      list.setItems(before);
      toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
    }
  };

  const remove = (track: Track) => edit({remove: [track.id]}, list.items().filter(({id}) => id !== track.id));

  const startOrdering = async() => {
    try {
      // * the order is of the whole list
      await list.loadRest();
      setOrdering(true);
    } catch(err) {
      log.error('the playlist did not load whole', err);
      toastNew({langPackKey: 'Pluma.Music.LoadFailed'});
    }
  };

  const deletePlaylist = async() => {
    try {
      await confirmationPopup({
        titleLangKey: 'Pluma.Music.DeletePlaylist',
        descriptionLangKey: 'Pluma.Music.DeletePlaylistText',
        button: {langKey: 'Delete', isDanger: true}
      });
    } catch(err) {
      return; // * the user thought better of it
    }

    try {
      await appPlumaMusicManager.deletePlaylist(playlist());
      if(tab.slider.getHistory().includes(tab)) tab.close();
    } catch(err) {
      log.error('the playlist was not deleted', err);
      toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
    }
  };

  const getAllTracks = async() => {
    await list.loadRest();
    return list.items();
  };

  onMount(() => {
    const buttons: ButtonMenuItemOptionsVerifiable[] = [
      ...getTracksMenu(getAllTracks, () => !!list.items().length),
      {
        icon: 'livestream',
        text: 'Pluma.Music.StartRadio',
        onClick: () => {
          // * the server knows the radio of a playlist by the library it is in, which holds one's own
          if(isOwn()) startPlaylistRadio(playlist().id);
          else startRadio(list.items()[0].id);
        },
        verify: () => source.type !== 'chart' && !!list.items().length
      }, {
        icon: 'forward',
        text: 'Pluma.Music.SendToChat',
        onClick: () => shareMusic(source.type === 'album' ?
          {kind: 'album', item: album() as Album} :
          {kind: 'playlist', item: playlist()}),
        // * an album is sent as a whole once its page has come
        verify: () => source.type === 'album' ? list.loaded() : source.type === 'playlist'
      }, {
        icon: 'user',
        text: 'Pluma.Music.OpenArtist',
        onClick: () => navigation.openArtist({id: album().artist_id, name: album().performer}),
        verify: () => album()?.artist_id !== undefined
      }, {
        icon: 'edit',
        text: 'Pluma.Music.EditPlaylist',
        onClick: () => showEditPlaylist(playlist()),
        verify: isOwn
      }, {
        icon: 'image',
        text: 'Pluma.Music.ChooseCover',
        onClick: () => choosePlaylistCover(playlist(), setPlaylist),
        verify: isOwn
      }, {
        icon: 'colorize',
        text: 'Pluma.Music.AutomaticCover',
        onClick: () => resetPlaylistCover(playlist(), setPlaylist),
        verify: () => isOwn() && !!playlist().pFlags.own_cover
      }, {
        icon: 'menu',
        text: 'Pluma.Music.ChangeOrder',
        onClick: startOrdering,
        verify: () => isOwn() && list.items().length > 1
      }, {
        icon: 'reactions',
        text: 'Pluma.Music.AddToLibrary',
        onClick: () => toggleSaved({kind: 'playlist', item: playlist()}, true, true),
        verify: () => !!playlist() && !isSaved({kind: 'playlist', item: playlist()})
      }, {
        icon: 'reactions_filled',
        text: 'Pluma.Music.RemoveFromLibrary',
        onClick: () => toggleSaved({kind: 'playlist', item: playlist()}, false, true),
        verify: () => !!playlist() && !isOwn()
      }, {
        icon: 'delete',
        text: 'Pluma.Music.DeletePlaylist',
        danger: true,
        onClick: deletePlaylist,
        verify: isOwn
      }
    ];
    const menu = ButtonMenuToggle({
      listenerSetter: tab.listenerSetter,
      direction: 'bottom-left',
      buttonOptions: {ariaLabel: 'MultiAccount.More'},
      buttons
    });
    tab.header.append(menu);
  });

  createEffect(() => {
    if(!ordering()) return;
    const done = ButtonIcon('checkround', {ariaLabel: 'Done'});
    attachClickEvent(done, () => setOrdering(false));
    tab.header.append(done);
    onCleanup(() => done.remove());
  });

  const sortable = createSortableList<Track>({
    items: list.items,
    getId: ({id}) => '' + id,
    container: () => tab.scrollable.container,
    onReorder: (items) => {
      if(items !== list.items()) edit({order: items.map(({id}) => id)}, items);
    }
  });

  const title = () => {
    switch(source.type) {
      case 'album': return album().title;
      case 'playlist': return playlist().title;
      case 'mix': return i18n(source.mix.title);
      case 'chart': return i18n(source.chart.title);
    }
  };
  const coverTitle = () => {
    switch(source.type) {
      case 'mix': return I18n.format(source.mix.title, true);
      case 'chart': return I18n.format(source.chart.title, true);
      default: return title() as string;
    }
  };
  const colors = 'colors' in source ? source.colors : getColorsOf(source.type === 'album' ? source.album.id : source.playlist.id);
  const detail = createMemo(() => {
    const parts: string[] = [];
    if(album()?.year) parts.push('' + album().year);
    if(list.count()) parts.push(I18n.format('Pluma.Music.Tracks', true) + ': ' + list.count());
    const duration = playlist()?.duration ?? (list.hasMore() ? 0 : list.items().reduce((sum, track) => sum + track.duration, 0));
    if(duration) parts.push(toHHMMSS(duration, true));
    return parts.join(' · ');
  });
  // * an album numbers its songs, a chart its places
  const place = (index: number) => source.type === 'album' || source.type === 'chart' ? index + 1 : undefined;

  return (
    <MusicScreen onScrolledBottom={list.loadMore}>
      <div class={styles.head}>
        <Cover
          photo={(album() ?? playlist())?.cover}
          colors={colors}
          size={COVER}
          title={coverTitle()}
          class={styles.headCover}
        />
        <div class={styles.headInfo}>
          <h1 class={styles.headTitle} dir="auto">{title()}</h1>
          <Show when={album()?.performer}>
            <button
              type="button"
              class={styles.headArtist}
              tabIndex={TAB_INDEX}
              disabled={album().artist_id === undefined}
              dir="auto"
              onClick={() => navigation.openArtist({id: album().artist_id, name: album().performer})}
            >
              {album().performer}
            </button>
          </Show>
          <Show when={playlist()}>
            <div class={styles.headAbout} dir="auto">
              {playlist().about || i18n(isOwn() ? 'Pluma.Music.YourPlaylist' : 'Pluma.Music.Playlist')}
            </div>
          </Show>
          <div class={styles.headDetail}>{detail()}</div>
          <Show when={!ordering()}>
            <PlayButtons tracks={list.items()} more={list.hasMore() ? list.loadRest : undefined} />
          </Show>
        </div>
        <div class={styles.headButtons}>
          <Show when={source.type !== 'mix' && source.type !== 'chart' && list.loaded()}>
            <DownloadListButton
              tracks={list.items()}
              part={source.type === 'album' ? {kind: 'album', item: album() as Album} : {kind: 'playlist', item: playlist()}}
              more={list.hasMore() ? list.loadRest : undefined}
            />
          </Show>
          <Show when={album()}><Heart item={{kind: 'album', item: album() as Album}} /></Show>
        </div>
      </div>
      <Show when={list.items().length}>
        <TrackHead noCover={source.type === 'album'} noAlbum={source.type === 'album'} />
      </Show>
      <For each={list.items()}>{(track, index) => (
        <TrackRow
          track={track}
          tracks={list.items()}
          index={index()}
          place={place(index())}
          noCover={source.type === 'album'}
          noAlbum={source.type === 'album'}
          subtitle={source.type === 'album' && track.performer === album().performer ? '' : undefined}
          playOptions={list.hasMore() ? {more: list.loadRest} : undefined}
          onRemove={isOwn() ? () => remove(track) : undefined}
          ref={sortable.itemRef('' + track.id)}
          style={sortable.itemStyle('' + track.id)}
          handle={ordering() && (
            <ButtonIconTsx icon="menu" class={styles.handle} tabIndex={-1} aria-hidden="true" {...sortable.dragHandleProps('' + track.id)} />
          )}
        />
      )}</For>
      <Show when={!list.error()} fallback={<LoadError error={list.error()} onRetry={list.retry} />}>
        <Show when={list.loaded() && !list.hasMore()} fallback={list.items().length ? <Loading /> : <SkeletonRows />}>
          <Show when={!list.items().length}>
            <Placeholder
              icon="note"
              title="Pluma.Music.Empty"
              text={isOwn() ? 'Pluma.Music.EmptyPlaylistText' : undefined}
            />
          </Show>
        </Show>
      </Show>
      <Show keyed when={source.type === 'album' && list.loaded() && album().artist_id}>
        {(artistId) => <MoreByArtist artist={{id: artistId, name: album().performer}} albumId={source.type === 'album' && source.album.id} />}
      </Show>
    </MusicScreen>
  );
}

/** The other albums of the performer, under an album */
function MoreByArtist(props: {artist: ArtistStub, albumId: MusicId}) {
  const navigation = useMusicNavigation();
  const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
  // * a shelf under the page: without it the page is whole all the same
  const [albums] = createResource(() => appPlumaMusicManager.getArtist(props.artist.id).then(({albums}) => {
    return albums.filter(({id}) => id !== props.albumId);
  }, (err) => {
    log.warn('the other albums did not load', err);
    return [] as Album[];
  }));
  return (
    <Show when={albums()?.length}>
      <Shelf title="Pluma.Music.MoreByArtist" onOpen={() => navigation.openArtist(props.artist)}>
        <For each={albums()}>{(album, index) => (
          <AlbumCard album={album} place={index()} subtitle={album.year ? '' + album.year : undefined} />
        )}</For>
      </Shelf>
    </Show>
  );
}
