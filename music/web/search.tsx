import {createEffect, createMemo, createSignal, For, Match, on, onCleanup, onMount, Show, Switch, untrack} from 'solid-js';
import {ChipTab, ChipTabs} from '@components/chipTabs';
import {IconTsx} from '@components/iconTsx';
import Row from '@components/rowTsx';
import {canFocus} from '@helpers/dom/canFocus';
import {i18n} from '@lib/langPack';
import {logger} from '@lib/logger';
import rootScope from '@lib/rootScope';
import {useAppState} from '@stores/appState';
import {AlbumCard, ArtistCard, PlaylistCard, Shelf, ShelfTitle} from '@components/plumaMusic/cards';
import {readHome} from '@components/plumaMusic/homeModel';
import {createPaged, createLoad, Page} from '@components/plumaMusic/loading';
import {getColorsAt, getColorsOf} from '@components/plumaMusic/palette';
import player from '@components/plumaMusic/player';
import {ArtistRow, Artists, EntityRow, TrackHead, TrackRow} from '@components/plumaMusic/rows';
import {LoadError, Loading, Placeholder, TextButton, TAB_INDEX, useMusicNavigation} from '@components/plumaMusic/screen';
import {isQueryChosen, isWide, query, Scope, scope, setQuery, setQueryChosen, setScope} from '@components/plumaMusic/shell';
import {createSearchField} from '@components/plumaMusic/side';
import type {Album, Artist, MusicFilter, MusicItems, Section, Track} from '@components/plumaMusic/types';
import {SkeletonRows} from '@components/plumaMusic/skeleton';
import styles from '@components/plumaMusic/music.module.scss';

const log = logger('PLUMA-MUSIC-SEARCH');
const RECENT = 10;
const SHOWN_TRACKS = 6;
const SHOWN_ARTISTS = 3;
const SUGGESTIONS = 4;

const SCOPES: Record<Scope, LangKey> = {
  all: 'Pluma.Music.All',
  tracks: 'Pluma.Music.Tracks',
  albums: 'Pluma.Music.Albums',
  artists: 'Pluma.Music.Artists'
};
type LangKey = Parameters<typeof i18n>[0];

/** What was searched for, kept with the account on this device */
export function useRecentSearches() {
  const [state, setState] = useAppState();
  const list = () => state.plumaMusicSearches ?? [];
  return {
    list,
    add: (query: string) => {
      setState('plumaMusicSearches', [query, ...list().filter((other) => other !== query)].slice(0, RECENT));
    },
    clear: () => {
      setState('plumaMusicSearches', []);
    }
  };
}

/** The search of the section: suggestions while typing, results by kind, what was searched before */
export default function Search(props: {sections: Section[], scrollElement: HTMLElement, visible: boolean}) {
  const recent = useRecentSearches();
  const text = () => query().trim();

  const remember = () => text() && recent.add(text());
  const choose = (value: string) => {
    setQuery(value);
    setQueryChosen(true);
    remember();
  };
  const input = createSearchField('Pluma.Music.SearchHint', choose);

  createEffect(on(() => props.visible, (visible) => {
    // * a wide window has its field in the left column
    if(visible && !untrack(isWide) && canFocus(true)) input.input.focus();
  }));

  // * another query starts from everything found
  createEffect(on(text, () => setScope('all'), {defer: true}));

  const hints = createHints(() => isQueryChosen() ? '' : text());

  return (
    <>
      <div class={styles.searchField}>{input.container}</div>
      <Show
        when={text()}
        fallback={
          <>
            <Recent list={recent.list()} onChoose={choose} onClear={recent.clear} />
            <Categories sections={props.sections} />
          </>
        }
      >
        <ChipTabs class={styles.scopes} view="secondary" value={scope()} onChange={(value) => void setScope(value as Scope)}>
          <For each={Object.keys(SCOPES) as Scope[]}>{(name) => <ChipTab value={name}>{i18n(SCOPES[name])}</ChipTab>}</For>
        </ChipTabs>
        <Show when={scope() === 'all'}>
          <HintRows hints={hints()} onChoose={choose} onUse={remember} />
        </Show>
        <Show keyed when={text()}>
          {(q) => (
            <Switch>
              <Match when={scope() === 'all'}>
                <Found q={q} onUse={remember} onScope={setScope} />
              </Match>
              <Match when={scope() === 'tracks'}>
                <FoundTracks q={q} onUse={remember} scrollElement={props.scrollElement} />
              </Match>
              <Match when={scope() === 'albums'}>
                <FoundAlbums q={q} onUse={remember} scrollElement={props.scrollElement} />
              </Match>
              <Match when={scope() === 'artists'}>
                <FoundArtists q={q} onUse={remember} scrollElement={props.scrollElement} />
              </Match>
            </Switch>
          )}
        </Show>
      </Show>
    </>
  );
}

type Hints = {queries: string[], artists: Artist[], tracks: Track[]};
const NO_HINTS: Hints = {queries: [], artists: [], tracks: []};

/** What the server knows already of a query, while its results are being looked for */
function createHints(query: () => string) {
  const [hints, setHints] = createSignal(NO_HINTS);
  let turn = 0;
  createEffect(on(query, async(q) => {
    const wanted = ++turn;
    if(!q) {
      setHints(NO_HINTS);
      return;
    }

    // * the results below say themselves when the search does not work
    const warn = (err: unknown): undefined => {
      log.warn('no hints', err);
    };
    const [queries, items] = await Promise.all([
      rootScope.managers.appPlumaMusicManager.getSuggestions(q).catch(warn),
      rootScope.managers.appPlumaMusicManager.getHints(q).catch(warn)
    ]);
    if(wanted !== turn) return;
    setHints({
      queries: (queries || []).filter((other) => other.toLowerCase() !== q.toLowerCase()).slice(0, SUGGESTIONS),
      artists: items?.artists ?? [],
      tracks: items?.tracks ?? []
    });
  }));
  onCleanup(() => ++turn);
  return hints;
}

function HintRows(props: {hints: Hints, onChoose: (query: string) => void, onUse: () => void}) {
  return (
    <>
      <Show when={props.hints.queries.length}>
        <div class={styles.queries}>
          <For each={props.hints.queries}>{(query) => <QueryRow icon="search" text={query} onClick={() => props.onChoose(query)} />}</For>
        </div>
      </Show>
      <div class={styles.hints}>
        <For each={props.hints.artists}>{(artist) => <ArtistRow artist={artist} onClick={props.onUse} />}</For>
        <For each={props.hints.tracks}>{(track, index) => (
          <EntityRow
            title={track.title}
            subtitle={<>{i18n('Pluma.Music.Song')}{' · '}<span dir="auto">{track.performer}</span></>}
            photo={track.cover}
            colors={getColorsOf(track.album_id ?? track.id)}
            onClick={() => {
              props.onUse();
              player.play(props.hints.tracks, index());
            }}
          />
        )}</For>
      </div>
    </>
  );
}

function QueryRow(props: {icon: Icon, text: string, onClick: () => void}) {
  return (
    <Row class={styles.queryRow} clickable={() => props.onClick()}>
      <Row.Icon icon={props.icon} noBackground />
      <Row.Title><span dir="auto">{props.text}</span></Row.Title>
    </Row>
  );
}

function Recent(props: {list: string[], onChoose: (query: string) => void, onClear: () => void}) {
  return (
    <Show when={props.list.length}>
      <ShelfTitle title="Pluma.Music.RecentSearches" right={<TextButton text="Clear" onClick={props.onClear} />} />
      <div class={styles.queries}>
        <For each={props.list}>{(query) => <QueryRow icon="recent" text={query} onClick={() => props.onChoose(query)} />}</For>
      </div>
    </Show>
  );
}

/**
 * The tiles of the empty search: the user's genre mixes and the charts, which the home screen
 * brings. The tile beside another is 135 degrees of hue away and the one under it 90.
 */
function Categories(props: {sections: Section[]}) {
  const navigation = useMusicNavigation();
  const tiles = createMemo(() => {
    const {genres, charts} = readHome(props.sections ?? []);
    return [
      ...genres.map((mix) => ({title: mix.title, icon: 'music_filled' as Icon, open: (place: number) => {
        navigation.openCollection({type: 'mix', mix, colors: getColorsAt('categories', place)});
      }})),
      ...charts.map((chart) => ({title: chart.title, icon: 'statistics_filled' as Icon, open: (place: number) => {
        navigation.openCollection({type: 'chart', chart, colors: getColorsAt('categories', place)});
      }}))
    ];
  });

  return (
    <Show when={tiles().length}>
      <ShelfTitle title="Pluma.Music.Categories" />
      <div class={styles.tiles}>
        <For each={tiles()}>{(tile, index) => {
          const colors = () => getColorsAt('categories', index());
          return (
            <button
              type="button"
              class={styles.tile}
              tabIndex={TAB_INDEX}
              style={{'--cover-from': colors()[0], '--cover-to': colors()[1], '--cover-light': colors()[2]}}
              onClick={() => tile.open(index())}
            >
              <IconTsx icon={tile.icon} class={styles.tileIcon} />
              <span class={styles.tileTitle} dir="auto">{i18n(tile.title)}</span>
            </button>
          );
        }}</For>
      </div>
    </Show>
  );
}

const NothingFound = () => <Placeholder icon="search" title="Pluma.Music.NothingFound" text="Pluma.Music.NothingFoundText" />;

/** Everything found, a little of each kind */
function Found(props: {q: string, onUse: () => void, onScope: (scope: Scope) => void}) {
  const navigation = useMusicNavigation();
  const found = createLoad<MusicItems>(() => rootScope.managers.appPlumaMusicManager.search(props.q, 'all'));
  const isEmpty = () => {
    const items = found.data();
    return !items.tracks.length && !items.albums.length && !items.artists.length && !items.playlists.length;
  };

  return (
    <Show
      when={found.data()}
      fallback={
        <Show when={found.error()} fallback={<SkeletonRows />}>
          <LoadError error={found.error()} onRetry={found.reload} />
        </Show>
      }
    >
      <Show when={isEmpty()}><NothingFound /></Show>
      <Show when={found.data().artists.length}>
        <Show
          when={isWide()}
          fallback={
            <>
              <ShelfTitle
                title="Pluma.Music.Artists"
                onOpen={found.data().artists.length > SHOWN_ARTISTS ? () => props.onScope('artists') : undefined}
              />
              <For each={found.data().artists.slice(0, SHOWN_ARTISTS)}>{(artist) => <ArtistRow artist={artist} onClick={props.onUse} />}</For>
            </>
          }
        >
          <Shelf title="Pluma.Music.Artists" onOpen={() => props.onScope('artists')}>
            <For each={found.data().artists}>{(artist, index) => <ArtistCard artist={artist} place={index()} onClick={props.onUse} />}</For>
          </Shelf>
        </Show>
      </Show>
      <Show when={found.data().albums.length}>
        <Shelf title="Pluma.Music.Albums" onOpen={() => props.onScope('albums')}>
          <For each={found.data().albums}>{(album, index) => <AlbumCard album={album} place={index()} onClick={props.onUse} />}</For>
        </Shelf>
      </Show>
      <Show when={found.data().playlists.length}>
        <Show
          when={isWide()}
          fallback={
            <>
              <ShelfTitle title="Pluma.Music.Playlists" />
              <For each={found.data().playlists}>{(playlist, index) => (
                <EntityRow
                  title={playlist.title}
                  subtitle={i18n('Pluma.Music.Playlist')}
                  photo={playlist.cover}
                  colors={getColorsAt('playlists', index())}
                  onClick={() => navigation.openCollection({type: 'playlist', playlist})}
                />
              )}</For>
            </>
          }
        >
          <Shelf title="Pluma.Music.Playlists">
            <For each={found.data().playlists}>{(playlist, index) => <PlaylistCard playlist={playlist} place={index()} />}</For>
          </Shelf>
        </Show>
      </Show>
      <Show when={found.data().tracks.length}>
        <ShelfTitle
          title="Pluma.Music.Tracks"
          onOpen={found.data().tracks.length > SHOWN_TRACKS ? () => props.onScope('tracks') : undefined}
        />
        <TrackHead />
        <For each={found.data().tracks.slice(0, SHOWN_TRACKS)}>{(track, index) => (
          <TrackRow track={track} tracks={found.data().tracks} index={index()} onPlay={props.onUse} />
        )}</For>
      </Show>
    </Show>
  );
}

type FoundProps = {q: string, onUse: () => void, scrollElement: HTMLElement};

/** A kind of what was found, all of it, by pages */
function createFound<T>(props: FoundProps, filter: MusicFilter, pick: (items: MusicItems) => T[]) {
  const {q, scrollElement} = props;
  const found = createPaged<T>(async(offset): Promise<Page<T>> => {
    const items = await rootScope.managers.appPlumaMusicManager.search(q, filter, offset);
    return {items: pick(items), count: items.count, next: items.nextOffset};
  });
  const onScroll = () => {
    if(scrollElement.scrollHeight - scrollElement.scrollTop - scrollElement.clientHeight < 600) found.loadMore();
  };
  onMount(() => scrollElement.addEventListener('scroll', onScroll, {passive: true}));
  onCleanup(() => scrollElement.removeEventListener('scroll', onScroll));

  const state = () => (
    <Show when={!found.error()} fallback={<LoadError error={found.error()} onRetry={found.retry} />}>
      <Show when={found.loaded()} fallback={<SkeletonRows />}>
        <Show when={found.hasMore()}><Loading /></Show>
        <Show when={!found.items().length}><NothingFound /></Show>
      </Show>
    </Show>
  );
  return {found, state};
}

function FoundTracks(props: FoundProps) {
  const {found, state} = createFound<Track>(props, 'tracks', ({tracks}) => tracks);
  return (
    <>
      <Show when={found.items().length}><TrackHead /></Show>
      <For each={found.items()}>{(track, index) => (
        <TrackRow track={track} tracks={found.items()} index={index()} onPlay={props.onUse} />
      )}</For>
      {state()}
    </>
  );
}

function FoundAlbums(props: FoundProps) {
  const {found, state} = createFound<Album>(props, 'albums', ({albums}) => albums);
  return (
    <>
      <div class={styles.grid}>
        <For each={found.items()}>{(album, index) => <AlbumCard album={album} place={index()} wide onClick={props.onUse} />}</For>
      </div>
      {state()}
    </>
  );
}

function FoundArtists(props: FoundProps) {
  const {found, state} = createFound<Artist>(props, 'artists', ({artists}) => artists);
  return (
    <>
      <Artists list={found.items()} onUse={props.onUse} />
      {state()}
    </>
  );
}
