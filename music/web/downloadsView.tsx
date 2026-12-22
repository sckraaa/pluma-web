import {createEffect, createMemo, For, on, Show} from 'solid-js';
import confirmationPopup from '@components/confirmationPopup';
import {toastNew} from '@components/toast';
import formatBytes from '@helpers/formatBytes';
import {i18n} from '@lib/langPack';
import {logger} from '@lib/logger';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import rootScope from '@lib/rootScope';
import {AlbumCard, PlaylistCard, ShelfTitle} from '@components/plumaMusic/cards';
import {PlayButtons} from '@components/plumaMusic/controls';
import {downloadOf, downloadsVersion} from '@components/plumaMusic/downloaded';
import {createLoad} from '@components/plumaMusic/loading';
import {TrackHead, TrackRow} from '@components/plumaMusic/rows';
import {LoadError, Loading, MusicScreen, Placeholder, TAB_INDEX} from '@components/plumaMusic/screen';
import styles from '@components/plumaMusic/music.module.scss';

const log = logger('PLUMA-MUSIC-DOWNLOADS-VIEW');

/** Asks, and deletes all that is kept here */
export async function removeAllDownloads() {
  const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
  try {
    await confirmationPopup({
      titleLangKey: 'Pluma.Music.RemoveAllDownloads',
      descriptionLangKey: 'Pluma.Music.RemoveAllDownloadsText',
      button: {langKey: 'Delete', isDanger: true}
    });
  } catch(err) {
    return; // * the user thought better of it
  }

  try {
    await appPlumaMusicManager.removeAllDownloads();
  } catch(err) {
    log.error('the downloads were not removed', err);
    toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
  }
}

/** The music kept in this browser: what is on its way, the lists and the tracks. It needs no network */
export default function Downloads() {
  const kept = createLoad(() => bindManagersToSession(rootScope.managers).appPlumaMusicManager.getDownloads());
  createEffect(on(downloadsVersion, () => kept.reload(), {defer: true}));
  const byState = (isDone: boolean) => createMemo(() => {
    return (kept.data()?.tracks ?? []).filter(({id}) => (downloadOf(id)?.state === 'done') === isDone);
  });
  const done = byState(true), loading = byState(false);

  return (
    <MusicScreen titled>
      <Show
        when={kept.data()}
        fallback={<Show when={kept.error()} fallback={<Loading />}><LoadError error={kept.error()} onRetry={kept.reload} /></Show>}
      >
        <div class={styles.downloadsAbout}>
          <Show when={kept.data().size}>{formatBytes(kept.data().size)}{' · '}</Show>
          {i18n('Pluma.Music.SavedInBrowser')}
        </div>
        <Show
          when={kept.data().tracks.length}
          fallback={<Placeholder icon="download" title="Pluma.Music.Empty" text="Pluma.Music.DownloadsEmptyText" />}
        >
          <Show when={done().length}><PlayButtons tracks={done()} /></Show>
          <Show when={loading().length}>
            <ShelfTitle title="Pluma.Music.Downloading" />
            <TrackHead />
            <For each={loading()}>{(track, index) => <TrackRow track={track} tracks={loading()} index={index()} />}</For>
          </Show>
          <Show when={kept.data().lists.length}>
            <div class={styles.grid}>
              <For each={kept.data().lists}>{(list, index) => list.kind === 'album' ?
                <AlbumCard album={list.item} place={index()} wide /> :
                <PlaylistCard playlist={list.item} place={index()} wide />
              }</For>
            </div>
          </Show>
          <Show when={done().length}>
            <ShelfTitle title="Pluma.Music.Tracks" />
            <TrackHead />
            <For each={done()}>{(track, index) => <TrackRow track={track} tracks={done()} index={index()} />}</For>
          </Show>
          <button type="button" class={`${styles.textButton} ${styles.danger}`} tabIndex={TAB_INDEX} onClick={removeAllDownloads}>
            {i18n('Pluma.Music.RemoveAllDownloads')}
          </button>
        </Show>
      </Show>
    </MusicScreen>
  );
}
