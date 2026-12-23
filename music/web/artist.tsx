import {createSignal, For, Show} from 'solid-js';
import {useSuperTab} from '@components/solidJsTabs/superTabProvider';
import {IconTsx} from '@components/iconTsx';
import {PreloaderTsx} from '@components/putPreloader';
import rootScope from '@lib/rootScope';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import I18n, {i18n} from '@lib/langPack';
import {AlbumCard, Shelf, ShelfTitle} from '@components/plumaMusic/cards';
import {Heart, PlayButtons} from '@components/plumaMusic/controls';
import Cover from '@components/plumaMusic/cover';
import {getLatest} from '@components/plumaMusic/homeModel';
import {createLoad} from '@components/plumaMusic/loading';
import {startArtistRadio} from '@components/plumaMusic/menus';
import {getColorsAt, getColorsOf} from '@components/plumaMusic/palette';
import player from '@components/plumaMusic/player';
import {TrackHead, TrackRow} from '@components/plumaMusic/rows';
import {LoadError, MusicScreen, TAB_INDEX, useMusicNavigation} from '@components/plumaMusic/screen';
import type {AppPlumaMusicArtistPartTab, AppPlumaMusicArtistTab} from '@components/plumaMusic/tabs';
import type {Artist} from '@components/plumaMusic/types';
import {SkeletonShelves} from '@components/plumaMusic/skeleton';
import styles from '@components/plumaMusic/music.module.scss';

const HERO = 400;
const SHOWN_TRACKS = 5;

/** An artist: the picture with the name over it, the latest release, the popular tracks and the albums */
export default function ArtistPage() {
  const [tab] = useSuperTab<typeof AppPlumaMusicArtistTab>();
  const navigation = useMusicNavigation();
  const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
  const stub = tab.payload;
  const page = createLoad(() => appPlumaMusicManager.getArtist(stub.id));
  const artist = () => page.data()?.artist ?? stub;
  const tracks = () => page.data()?.topTracks ?? [];
  const albums = () => page.data()?.albums ?? [];
  const latest = () => getLatest(albums());
  const [busy, setBusy] = createSignal(false);

  return (
    <MusicScreen>
      <div class={styles.hero}>
        {/* a wide window has the picture whole, over itself blurred: a strip cut out of a square loses the face */}
        <div class={styles.heroBackdrop} aria-hidden="true">
          <Cover photo={artist().photo} colors={getColorsOf(stub.id)} size={64} icon="person_filled" />
        </div>
        <Cover photo={artist().photo} colors={getColorsOf(stub.id)} size={HERO} icon="person_filled" class={styles.heroPhoto} />
        <div class={styles.heroNames}>
          <h1 class={styles.heroTitle} dir="auto">{artist().name}</h1>
          <button
            type="button"
            class={styles.heroPlay}
            tabIndex={TAB_INDEX}
            disabled={!tracks().length}
            aria-label={I18n.format('Pluma.Music.Listen', true)}
            onClick={() => player.playAll(tracks())}
          >
            <IconTsx icon="largeplay_filled" />
          </button>
        </div>
      </div>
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
          <Show when={!busy()} fallback={<PreloaderTsx class={styles.buttonPreloader} />}><IconTsx icon="livestream" /></Show>
          {i18n('Pluma.Music.StartRadio')}
        </button>
      </div>
      <Show
        when={page.data()}
        fallback={
          <Show when={page.error()} fallback={<SkeletonShelves />}>
            <LoadError error={page.error()} onRetry={page.reload} />
          </Show>
        }
      >
        <Show keyed when={latest()}>
          {(album) => (
            <button type="button" class={styles.latest} tabIndex={TAB_INDEX} onClick={() => navigation.openAlbum(album)}>
              <Cover photo={album.cover} colors={getColorsAt('albums', 0)} size={110} title={album.title} class={styles.latestCover} />
              <div class={styles.latestNames}>
                <div class={styles.latestCaption}>{i18n('Pluma.Music.LatestRelease')}{' · '}{album.year}</div>
                <div class={styles.latestTitle} dir="auto">{album.title}</div>
                <Show when={album.tracks_count}>
                  <div class={styles.headDetail}>{i18n('Pluma.Music.Tracks')}{': '}{album.tracks_count}</div>
                </Show>
              </div>
              <IconTsx icon="next" class={styles.chevron} />
            </button>
          )}
        </Show>
        <Show when={tracks().length}>
          <ShelfTitle
            title="Pluma.Music.Popular"
            onOpen={tracks().length > SHOWN_TRACKS ? () => navigation.openArtistPart({artist: artist(), tracks: tracks()}) : undefined}
          />
          <TrackHead />
          <For each={tracks().slice(0, SHOWN_TRACKS)}>{(track, index) => (
            <TrackRow track={track} tracks={tracks()} index={index()} subtitle={track.album} />
          )}</For>
        </Show>
        <Show when={albums().length}>
          <Shelf title="Pluma.Music.Albums" onOpen={() => navigation.openArtistPart({artist: artist(), albums: albums()})}>
            <For each={albums()}>{(album, index) => (
              <AlbumCard album={album} place={index()} subtitle={album.year ? '' + album.year : undefined} />
            )}</For>
          </Shelf>
        </Show>
      </Show>
    </MusicScreen>
  );
}

/** All the popular tracks of an artist, or all the albums */
export function ArtistPart() {
  const [tab] = useSuperTab<typeof AppPlumaMusicArtistPartTab>();
  const {tracks, albums} = tab.payload;
  return (
    <MusicScreen titled>
      <Show when={tracks}>
        <PlayButtons tracks={tracks} />
        <TrackHead />
        <For each={tracks}>{(track, index) => <TrackRow track={track} tracks={tracks} index={index()} subtitle={track.album} />}</For>
      </Show>
      <Show when={albums}>
        <div class={styles.grid}>
          <For each={albums}>{(album, index) => (
            <AlbumCard album={album} place={index()} subtitle={album.year ? '' + album.year : undefined} wide />
          )}</For>
        </div>
      </Show>
    </MusicScreen>
  );
}
