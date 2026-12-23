import {createSignal, For, JSX, ParentProps, Show} from 'solid-js';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import {IconTsx} from '@components/iconTsx';
import {PreloaderTsx} from '@components/putPreloader';
import {toastNew} from '@components/toast';
import I18n, {i18n, LangPackKey} from '@lib/langPack';
import isDocumentRTL from '@helpers/dom/isDocumentRTL';
import classNames from '@helpers/string/classNames';
import rootScope from '@lib/rootScope';
import type {Photo} from '@layer';
import {Heart} from '@components/plumaMusic/controls';
import Cover from '@components/plumaMusic/cover';
import {PLAY_ERROR_KEYS, toMusicError} from '@components/plumaMusic/errors';
import {inColumns, Pick} from '@components/plumaMusic/homeModel';
import {startArtistRadio} from '@components/plumaMusic/menus';
import OwnCover, {OwnPlaylist} from '@components/plumaMusic/ownCover';
import {ColorRow, Colors, getColorsAt} from '@components/plumaMusic/palette';
import player from '@components/plumaMusic/player';
import {TrackRow} from '@components/plumaMusic/rows';
import {TAB_INDEX, useMusicNavigation} from '@components/plumaMusic/screen';
import type {Album, Artist, Playlist, Track} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/music.module.scss';

const CARD = 136;
const CHART_ROWS = 4;

/** The title over a row of cards; with `onOpen` it opens the whole list */
export function ShelfTitle(props: {title: LangPackKey, onOpen?: () => void, right?: JSX.Element}) {
  return (
    <div class={styles.shelfHead}>
      <Show when={props.onOpen} fallback={<h2 class={styles.shelfTitle}>{i18n(props.title)}</h2>}>
        <h2 class={styles.shelfTitle}>
          <button type="button" class={styles.shelfOpen} tabIndex={TAB_INDEX} onClick={() => props.onOpen()}>
            {i18n(props.title)}
            <IconTsx icon="next" class={styles.shelfChevron} />
          </button>
        </h2>
      </Show>
      {props.right}
    </div>
  );
}

/** A row of cards that scrolls sideways, with arrows for a mouse without a sideways wheel */
export function Shelf(props: ParentProps<{title: LangPackKey, onOpen?: () => void}>) {
  let list!: HTMLDivElement;
  const scroll = (direction: number) => {
    list.scrollBy({left: direction * (isDocumentRTL() ? -1 : 1) * list.clientWidth * .8, behavior: 'smooth'});
  };

  return (
    <section class={styles.shelf}>
      <ShelfTitle
        title={props.title}
        onOpen={props.onOpen}
        right={
          // * the list itself scrolls from the keyboard, and by a finger
          <div class={styles.shelfArrows} aria-hidden="true">
            <ButtonIconTsx icon="next" class={styles.shelfBack} tabIndex={-1} onClick={() => scroll(-1)} />
            <ButtonIconTsx icon="next" tabIndex={-1} onClick={() => scroll(1)} />
          </div>
        }
      />
      <div class={classNames(styles.shelfList, 'no-scrollbar')} ref={list}>{props.children}</div>
    </section>
  );
}

/** A cover with a name under it: an album, a playlist, a mix; round with the name centred: an artist */
export function Card(props: {
  title: JSX.Element,
  subtitle?: JSX.Element,
  photo?: Photo,
  colors: Colors,
  coverTitle?: string,
  icon?: Icon,
  circle?: boolean,
  busy?: boolean,
  wide?: boolean,
  onClick: () => void
}) {
  return (
    <button
      type="button"
      class={classNames(styles.card, props.circle && styles.cardCircle, props.wide && styles.cardWide)}
      tabIndex={TAB_INDEX}
      aria-busy={props.busy}
      onClick={() => props.onClick()}
    >
      <div class={styles.cardCover}>
        <Cover
          photo={props.photo}
          colors={props.colors}
          size={CARD}
          title={props.coverTitle}
          icon={props.icon}
          circle={props.circle}
        />
        <Show when={props.busy}><div class={styles.mark}><PreloaderTsx class={styles.markPreloader} /></div></Show>
      </div>
      <div class={styles.cardTitle} dir="auto">{props.title}</div>
      <Show when={props.subtitle}><div class={styles.cardSubtitle} dir="auto">{props.subtitle}</div></Show>
    </button>
  );
}

export function AlbumCard(props: {album: Album, place: number, row?: ColorRow, wide?: boolean, subtitle?: string, onClick?: () => void}) {
  const navigation = useMusicNavigation();
  return (
    <Card
      title={props.album.title}
      subtitle={props.subtitle ?? props.album.performer}
      photo={props.album.cover}
      colors={getColorsAt(props.row ?? 'albums', props.place)}
      coverTitle={props.album.title}
      wide={props.wide}
      onClick={() => {
        props.onClick?.();
        navigation.openAlbum(props.album);
      }}
    />
  );
}

/** A playlist the section keeps itself */
export function OwnCard(props: {name: OwnPlaylist, title: LangPackKey, onClick: () => void}) {
  return (
    <button type="button" class={classNames(styles.card, styles.cardWide)} tabIndex={TAB_INDEX} onClick={() => props.onClick()}>
      <div class={styles.cardCover}><OwnCover name={props.name} class={styles.ownCover} /></div>
      <div class={styles.cardTitle}>{i18n(props.title)}</div>
    </button>
  );
}

export function PlaylistCard(props: {playlist: Playlist, place: number, wide?: boolean}) {
  const navigation = useMusicNavigation();
  return (
    <Card
      title={props.playlist.title}
      subtitle={i18n('Pluma.Music.Playlist')}
      photo={props.playlist.cover}
      colors={getColorsAt('playlists', props.place)}
      coverTitle={props.playlist.title}
      wide={props.wide}
      onClick={() => navigation.openCollection({type: 'playlist', playlist: props.playlist})}
    />
  );
}

export function ArtistCard(props: {artist: Artist, place: number, wide?: boolean, onClick?: () => void}) {
  const navigation = useMusicNavigation();
  return (
    <Card
      title={props.artist.name}
      subtitle={i18n('Pluma.Music.Artist')}
      photo={props.artist.photo}
      colors={getColorsAt('artists', props.place)}
      icon="person_filled"
      circle
      wide={props.wide}
      onClick={() => {
        props.onClick?.();
        navigation.openArtist(props.artist);
      }}
    />
  );
}

/** A station: the radio of an artist, which starts at once instead of opening a page */
export function StationCard(props: {artist: Artist, place: number}) {
  const [busy, setBusy] = createSignal(false);
  return (
    <Card
      title={props.artist.name}
      subtitle={i18n('Pluma.Music.Station')}
      photo={props.artist.photo}
      colors={getColorsAt('stations', props.place)}
      coverTitle={props.artist.name}
      busy={busy()}
      onClick={async() => {
        if(busy()) return;
        setBusy(true);
        await startArtistRadio(props.artist.id);
        setBusy(false);
      }}
    />
  );
}

/** A track that plays among others of its shelf */
export function TrackCard(props: {track: Track, tracks: Track[], place: number}) {
  return (
    <Card
      title={props.track.title}
      subtitle={props.track.performer}
      photo={props.track.cover}
      colors={getColorsAt('recent', props.place)}
      coverTitle={props.track.title}
      onClick={() => player.isCurrent(props.track.id) ? player.toggle() : player.play(props.tracks, props.tracks.indexOf(props.track))}
    />
  );
}

/** The first pictures of a mix, which has none of its own */
function getFan(tracks: Track[]) {
  const albums = new Set<string>();
  return tracks.filter(({cover, album_id, id}) => {
    const key = '' + (album_id ?? 't' + id);
    if(!cover || albums.has(key)) return false;
    albums.add(key);
    return true;
  }).slice(0, 3).map(({cover}) => cover);
}

/**
 * A wide coloured card of "Top picks for you". Its colour comes from its place in the row, from
 * Pluma's green on: neighbours never share one, whatever their pictures are.
 */
export function PickCard(props: {pick: Pick, place: number}) {
  const navigation = useMusicNavigation();
  const [busy, setBusy] = createSignal(false);
  const {pick} = props;
  const colors = getColorsAt('picks', props.place);
  const title = pick.type === 'mix' ? i18n(pick.mix.title) : pick.album.title;
  const label = pick.type === 'mix' ? I18n.format(pick.mix.title, true) : pick.album.title;
  const subtitle = pick.type === 'mix' ? pick.mix.text && i18n(pick.mix.text) : pick.album.performer;
  const fan = pick.type === 'mix' ? getFan(pick.mix.tracks) : [];

  const open = () => {
    if(pick.type === 'mix') navigation.openCollection({type: 'mix', mix: pick.mix, colors});
    else navigation.openAlbum(pick.album);
  };

  const play = async() => {
    if(pick.type === 'mix') {
      player.playAll(pick.mix.tracks);
      return;
    }

    if(busy()) return;
    setBusy(true);
    try {
      const {tracks} = await rootScope.managers.appPlumaMusicManager.getAlbum(pick.album.id);
      player.playAll(tracks);
    } catch(err) {
      toastNew({langPackKey: PLAY_ERROR_KEYS[toMusicError(err)]});
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class={styles.pick} style={{'--cover-from': colors[0], '--cover-to': colors[1], '--cover-light': colors[2]}}>
      <button type="button" class={styles.pickOpen} tabIndex={TAB_INDEX} aria-label={label} onClick={open} />
      <Show
        when={pick.type === 'album' && pick}
        fallback={
          <div class={styles.pickFan} aria-hidden="true">
            <For each={fan} fallback={<IconTsx icon="music_filled" class={styles.pickIcon} />}>
              {(cover) => <Cover photo={cover} colors={colors} size={96} class={styles.pickFanCover} />}
            </For>
          </div>
        }
      >
        {(pick) => (
          <Cover photo={pick().album.cover} colors={colors} size={112} title={pick().album.title} class={styles.pickCover} />
        )}
      </Show>
      <div class={styles.pickText}>
        <div class={styles.pickCaption}>{i18n(pick.caption)}</div>
        <div class={styles.pickTitle} dir="auto">{title}</div>
        <Show when={subtitle}><div class={styles.pickSubtitle} dir="auto">{subtitle}</div></Show>
      </div>
      <div class={styles.pickButtons}>
        <ButtonIconTsx
          class={styles.pickPlay}
          tabIndex={TAB_INDEX}
          aria-label={I18n.format('Pluma.Music.Listen', true)}
          aria-busy={busy()}
          onClick={play}
        >
          <Show when={!busy()} fallback={<PreloaderTsx class={styles.markPreloader} />}><IconTsx icon="largeplay_filled" /></Show>
        </ButtonIconTsx>
        <Show when={pick.type === 'album' && pick}>
          {(pick) => <Heart item={{kind: 'album', item: pick().album}} class={styles.pickHeart} />}
        </Show>
      </div>
    </div>
  );
}

/** The head of a chart in columns of four */
export function ChartShelf(props: {title: LangPackKey, tracks: Track[], onOpen: () => void}) {
  return (
    <Shelf title={props.title} onOpen={props.onOpen}>
      <For each={inColumns(props.tracks, CHART_ROWS)}>{(column, columnIndex) => (
        <div class={styles.column}>
          <For each={column}>{(track, rowIndex) => {
            const index = columnIndex() * CHART_ROWS + rowIndex();
            return <TrackRow track={track} tracks={props.tracks} index={index} place={index + 1} compact />;
          }}</For>
        </div>
      )}</For>
    </Shelf>
  );
}
