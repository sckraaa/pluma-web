import {createSignal, For, Show} from 'solid-js';
import {useSuperTab} from '@components/solidJsTabs/superTabProvider';
import {IconTsx} from '@components/iconTsx';
import rootScope from '@lib/rootScope';
import {i18n} from '@lib/langPack';
import {AlbumCard, Shelf, ShelfTitle} from '@components/plumaMusic/cards';
import {Heart, PlayButtons} from '@components/plumaMusic/controls';
import Cover from '@components/plumaMusic/cover';
import {createLoad} from '@components/plumaMusic/loading';
import {startArtistRadio} from '@components/plumaMusic/menus';
import {getColorsOf} from '@components/plumaMusic/palette';
import {TrackRow} from '@components/plumaMusic/rows';
import {LoadError, Loading, MusicScreen, TAB_INDEX} from '@components/plumaMusic/screen';
import type {AppPlumaMusicArtistTab} from '@components/plumaMusic/tabs';
import type {Artist} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/music.module.scss';

const COVER = 160;
const SHOWN_TRACKS = 10;

/** An artist: the picture, the popular tracks and the albums */
export default function ArtistPage() {
  const [tab] = useSuperTab<typeof AppPlumaMusicArtistTab>();
  const stub = tab.payload;
  const page = createLoad(() => rootScope.managers.appPlumaMusicManager.getArtist(stub.id));
  const artist = () => page.data()?.artist ?? stub;
  const [busy, setBusy] = createSignal(false);

  return (
    <MusicScreen>
      <div class={styles.head}>
        <Cover
          photo={artist().photo}
          colors={getColorsOf(stub.id)}
          size={COVER}
          icon="person_filled"
          circle
          class={styles.headCover}
        />
        <h1 class={styles.headTitle} dir="auto">{artist().name}</h1>
        <div class={styles.headActions}>
          <Heart item={{kind: 'artist', item: artist() as Artist}} />
          <button
            type="button"
            class={styles.textButton}
            tabIndex={TAB_INDEX}
            disabled={busy()}
            onClick={async() => {
              setBusy(true);
              await startArtistRadio(stub.id);
              setBusy(false);
            }}
          >
            <IconTsx icon="livestream" />
            {i18n('Pluma.Music.StartRadio')}
          </button>
        </div>
      </div>
      <Show
        when={page.data()}
        fallback={
          <Show when={page.error()} fallback={<Loading />}>
            <LoadError error={page.error()} onRetry={page.reload} />
          </Show>
        }
      >
        <Show when={page.data().topTracks.length}>
          <PlayButtons tracks={page.data().topTracks} />
          <ShelfTitle title="Pluma.Music.Popular" />
          <For each={page.data().topTracks.slice(0, SHOWN_TRACKS)}>{(track, index) => (
            <TrackRow track={track} tracks={page.data().topTracks} index={index()} subtitle={track.album} />
          )}</For>
        </Show>
        <Show when={page.data().albums.length}>
          <Shelf title="Pluma.Music.Albums">
            <For each={page.data().albums}>{(album, index) => (
              <AlbumCard album={album} place={index()} subtitle={album.year ? '' + album.year : undefined} />
            )}</For>
          </Shelf>
        </Show>
      </Show>
    </MusicScreen>
  );
}
