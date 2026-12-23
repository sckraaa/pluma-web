import {createEffect, createMemo, For, on, Show} from 'solid-js';
import confirmationPopup from '@components/confirmationPopup';
import {toastNew} from '@components/toast';
import formatBytes from '@helpers/formatBytes';
import {i18n} from '@lib/langPack';
import {logger} from '@lib/logger';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import rootScope from '@lib/rootScope';
import {AlbumCard, OwnCard, PlaylistCard, ShelfTitle} from '@components/plumaMusic/cards';
import {PlayButtons} from '@components/plumaMusic/controls';
import {downloadOf, downloadsVersion} from '@components/plumaMusic/downloaded';
import {createLoad} from '@components/plumaMusic/loading';
import {TrackHead, TrackRow} from '@components/plumaMusic/rows';
import OwnCover from '@components/plumaMusic/ownCover';
import {LoadError, MusicScreen, Placeholder, TAB_INDEX, useMusicNavigation} from '@components/plumaMusic/screen';
import {SkeletonRows} from '@components/plumaMusic/skeleton';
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
  const navigation = useMusicNavigation();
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
        fallback={<Show when={kept.error()} fallback={<SkeletonRows />}><LoadError error={kept.error()} onRetry={kept.reload} /></Show>}
      >
        <Show
          when={kept.data().tracks.length}
          fallback={<Placeholder icon="download" title="Pluma.Music.Empty" text="Pluma.Music.DownloadsEmptyText" />}
        >
          <div class={styles.head}>
            <OwnCover name="downloads" class={styles.headCover} />
            <div class={styles.headInfo}>
              <h1 class={styles.headTitle}>{i18n('Pluma.Music.Downloaded')}</h1>
              <div class={styles.headDetail}>
                {i18n('Pluma.Music.Tracks')}{': '}{done().length}
                <Show when={kept.data().size}>{' · '}{formatBytes(kept.data().size, 1)}</Show>
              </div>
              <div class={styles.headAbout}>{i18n('Pluma.Music.SavedInBrowser')}</div>
              <Show when={done().length}><PlayButtons tracks={done()} /></Show>
            </div>
          </div>
          <Show when={loading().length}>
            <ShelfTitle title="Pluma.Music.Downloading" />
            <TrackHead />
            <For each={loading()}>{(track, index) => <TrackRow track={track} tracks={loading()} index={index()} />}</For>
          </Show>
          <Show when={kept.data().lists.length}>
            <div class={styles.grid}>
              <For each={kept.data().lists}>{(list, index) => {
                switch(list.kind) {
                  case 'album': return <AlbumCard album={list.item} place={index()} wide />;
                  case 'playlist': return <PlaylistCard playlist={list.item} place={index()} wide />;
                  case 'liked': return <OwnCard name="liked" title="Pluma.Music.Liked" onClick={() => navigation.openLibrary('tracks')} />;
                }
              }}</For>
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
