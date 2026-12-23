import {createMemo, For, onMount, Show} from 'solid-js';
import {useAppConfig} from '@stores/appState';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import rootScope from '@lib/rootScope';
import {AlbumCard, ArtistCard, Card, ChartShelf, PickCard, Shelf, StationCard, TrackCard} from '@components/plumaMusic/cards';
import {i18n} from '@lib/langPack';
import I18n from '@lib/langPack';
import {isHomeEmpty, readHome} from '@components/plumaMusic/homeModel';
import {createLoad} from '@components/plumaMusic/loading';
import {getColorsAt} from '@components/plumaMusic/palette';
import {LoadError, Placeholder, useMusicNavigation} from '@components/plumaMusic/screen';
import type {Section} from '@components/plumaMusic/types';
import {SkeletonShelves} from '@components/plumaMusic/skeleton';
import styles from '@components/plumaMusic/music.module.scss';

export function createHomeLoad() {
  const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
  const load = createLoad<Section[]>(() => appPlumaMusicManager.getHome());
  onMount(async() => {
    // * the screen as it was last time, while the server is asked
    const kept = await appPlumaMusicManager.getKeptHome();
    if(kept && !load.data()) load.setData(kept);
  });
  return load;
}

export default function Home(props: {load: ReturnType<typeof createHomeLoad>}) {
  const navigation = useMusicNavigation();
  const home = createMemo(() => props.load.data() && readHome(props.load.data()));
  // * whose data the radio stands on: the licence of the data asks for this line
  const credit = () => (useAppConfig() as {pluma_music_radio_credit?: string} | undefined)?.pluma_music_radio_credit;

  return (
    <Show
      when={home()}
      fallback={
        <Show when={props.load.error()} fallback={<SkeletonShelves />}>
          <LoadError error={props.load.error()} onRetry={props.load.reload} />
        </Show>
      }
    >
      <Show when={isHomeEmpty(home())}>
        <Placeholder icon="note" title="Pluma.Music.Empty" text="Pluma.Music.EmptyHistoryText" />
      </Show>
      <Show when={home().picks.length}>
        <Shelf title="Pluma.Music.Home.TopPicks">
          <For each={home().picks}>{(pick, index) => <PickCard pick={pick} place={index()} />}</For>
        </Shelf>
      </Show>
      <Show when={home().recent.albums.length + home().recent.tracks.length}>
        <Shelf title="Pluma.Music.Home.Recent" onOpen={() => navigation.openLibrary('history')}>
          <For each={home().recent.albums}>{(album, index) => <AlbumCard album={album} place={index()} row="recent" />}</For>
          <For each={home().recent.tracks}>{(track, index) => (
            <TrackCard track={track} tracks={home().recent.tracks} place={home().recent.albums.length + index()} />
          )}</For>
        </Shelf>
      </Show>
      <Show when={home().genres.length}>
        <Shelf title="Pluma.Music.Home.MadeForYou">
          <For each={home().genres}>{(mix, index) => {
            const colors = () => getColorsAt('mixes', index());
            return (
              <Card
                title={i18n(mix.title)}
                colors={colors()}
                coverTitle={I18n.format(mix.title, true)}
                onClick={() => navigation.openCollection({type: 'mix', mix, colors: colors()})}
              />
            );
          }}</For>
        </Shelf>
      </Show>
      <Show when={home().stations.length}>
        <Shelf title="Pluma.Music.Home.Stations">
          <For each={home().stations}>{(artist, index) => <StationCard artist={artist} place={index()} />}</For>
        </Shelf>
      </Show>
      <Show when={home().newAlbums.length}>
        <Shelf title="Pluma.Music.Home.NewAlbums">
          <For each={home().newAlbums}>{(album, index) => <AlbumCard album={album} place={index()} />}</For>
        </Shelf>
      </Show>
      <Show when={home().artists.length}>
        <Shelf title="Pluma.Music.Home.Artists">
          <For each={home().artists}>{(artist, index) => <ArtistCard artist={artist} place={index()} />}</For>
        </Shelf>
      </Show>
      <For each={home().charts}>{(chart, index) => (
        <ChartShelf
          title={chart.title}
          tracks={chart.tracks}
          onOpen={() => navigation.openCollection({type: 'chart', chart, colors: getColorsAt('charts', index())})}
        />
      )}</For>
      <Show when={credit()}>
        <div class={styles.credit}>{credit()}</div>
      </Show>
    </Show>
  );
}
