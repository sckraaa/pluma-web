import {createEffect, createMemo, createSignal, For, Match, on, onCleanup, onMount, Show, Switch} from 'solid-js';
import {ChipTab, ChipTabs} from '@components/chipTabs';
import {IconTsx} from '@components/iconTsx';
import InputSearch from '@components/inputSearch';
import Row from '@components/rowTsx';
import {canFocus} from '@helpers/dom/canFocus';
import {i18n} from '@lib/langPack';
import {logger} from '@lib/logger';
import rootScope from '@lib/rootScope';
import {useAppState} from '@stores/appState';
import {AlbumCard, Shelf, ShelfTitle} from '@components/plumaMusic/cards';
import {readHome} from '@components/plumaMusic/homeModel';
import {createPaged, createLoad, Page} from '@components/plumaMusic/loading';
import {getColorsAt} from '@components/plumaMusic/palette';
import {ArtistRow, EntityRow, TrackRow} from '@components/plumaMusic/rows';
import {LoadError, Loading, Placeholder, TextButton, TAB_INDEX, useMusicNavigation} from '@components/plumaMusic/screen';
import type {Album, Artist, MusicFilter, MusicItems, Section, Track} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/music.module.scss';

const log = logger('PLUMA-MUSIC-SEARCH');
const RECENT = 10;
const SHOWN_TRACKS = 6;
const SHOWN_ARTISTS = 3;
const SUGGESTIONS = 4;

type Scope = Extract<MusicFilter, 'all' | 'tracks' | 'albums' | 'artists'>;
const SCOPES: Record<Scope, LangKey> = {
  all: 'Pluma.Music.All',
  tracks: 'Pluma.Music.Tracks',
  albums: 'Pluma.Music.Albums',
  artists: 'Pluma.Music.Artists'
};
type LangKey = Parameters<typeof i18n>[0];

/** What was searched for, kept with the account on this device */
function useRecentSearches() {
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
export default function Search(props: {sections: Section[], scrollElement: HTMLElement, visible: boolean, onSelectScope?: () => void}) {
  const recent = useRecentSearches();
  const [query, setQuery] = createSignal('');
  /** The query was chosen, not still being typed: nothing is suggested for it */
  const [chosen, setChosen] = createSignal(false);
  const [scope, setScope] = createSignal<Scope>('all');
  const text = () => query().trim();

  const input = new InputSearch({
    placeholder: 'Pluma.Music.SearchHint',
    onChange: (value) => {
      setChosen(false);
      setQuery(value);
    },
    onEnter: () => choose(input.input.value)
  });
  onCleanup(() => input.remove());

  const remember = () => text() && recent.add(text());
  const choose = (value: string) => {
    if(input.input.value !== value) input.inputField.setValueSilently(value);
    setQuery(value);
    setChosen(true);
    remember();
  };

  createEffect(on(() => props.visible, (visible) => {
    if(visible && canFocus(true)) input.input.focus();
  }));

  // * another query starts from everything found
  createEffect(on(text, () => setScope('all'), {defer: true}));

  const suggestions = createSuggestions(() => chosen() ? '' : text());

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
          <For each={suggestions()}>{(suggestion) => (
            <QueryRow icon="search" text={suggestion} onClick={() => choose(suggestion)} />
          )}</For>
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

function createSuggestions(query: () => string) {
  const [suggestions, setSuggestions] = createSignal<string[]>([]);
  let turn = 0;
  createEffect(on(query, async(q) => {
    const wanted = ++turn;
    if(!q) {
      setSuggestions([]);
      return;
    }

    try {
      const found = await rootScope.managers.appPlumaMusicManager.getSuggestions(q);
      if(wanted !== turn) return;
      setSuggestions(found.filter((other) => other.toLowerCase() !== q.toLowerCase()).slice(0, SUGGESTIONS));
    } catch(err) {
      // * the results below say themselves when the search does not work
      log.warn('no suggestions', err);
      if(wanted === turn) setSuggestions([]);
    }
  }));
  onCleanup(() => ++turn);
  return suggestions;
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
      <For each={props.list}>{(query) => <QueryRow icon="recent" text={query} onClick={() => props.onChoose(query)} />}</For>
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
        <Show when={found.error()} fallback={<Loading />}>
          <LoadError error={found.error()} onRetry={found.reload} />
        </Show>
      }
    >
      <Show when={isEmpty()}><NothingFound /></Show>
      <Show when={found.data().artists.length}>
        <ShelfTitle
          title="Pluma.Music.Artists"
          onOpen={found.data().artists.length > SHOWN_ARTISTS ? () => props.onScope('artists') : undefined}
        />
        <For each={found.data().artists.slice(0, SHOWN_ARTISTS)}>{(artist) => <ArtistRow artist={artist} onClick={props.onUse} />}</For>
      </Show>
      <Show when={found.data().albums.length}>
        <Shelf title="Pluma.Music.Albums" onOpen={() => props.onScope('albums')}>
          <For each={found.data().albums}>{(album, index) => <AlbumCard album={album} place={index()} onClick={props.onUse} />}</For>
        </Shelf>
      </Show>
      <Show when={found.data().playlists.length}>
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
      </Show>
      <Show when={found.data().tracks.length}>
        <ShelfTitle
          title="Pluma.Music.Tracks"
          onOpen={found.data().tracks.length > SHOWN_TRACKS ? () => props.onScope('tracks') : undefined}
        />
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
      <Show when={found.loaded()} fallback={<Loading />}>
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
      <For each={found.items()}>{(artist) => <ArtistRow artist={artist} onClick={props.onUse} />}</For>
      {state()}
    </>
  );
}
