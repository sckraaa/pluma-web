/*
 * The Music section of Pluma (ADR 0077 of the server repository): the tab of the left sidebar, its
 * pages and the player. ci/patch.py copies this directory, music/web of pluma-web, to
 * src/components/plumaMusic; the build typechecks it with the rest of the sources and runs its
 * tests. This file is what the sidebar opens the section by:
 *
 * - schema.ts, message.ts: what the workers and the shared player read, without anything else;
 * - manager.ts: the methods of the section, a manager of the worker;
 * - player.ts over playerCore.ts and queue.ts: the queue that plays in the app's own player;
 * - library.ts: what the user has saved, for the hearts;
 * - shell.ts, places.ts, side.tsx: a wide window, its left column and the place the section was left at;
 * - tabs.ts and the .tsx files: the screens; fullPlayer.tsx, clip.ts: the player opened in full;
 * - media.ts, bubble.tsx, chatQueue.ts, chatPlay.ts: the section's media as messages of a chat;
 * - share.tsx, timecode.tsx, preview.ts, picker.tsx: how they are sent;
 * - listening.ts, listeningViews.tsx: what people listen to now;
 * - downloads.ts in the worker, downloaded.ts in a tab: the music kept in this browser.
 */

import type SidebarSlider from '@components/slider';
import mediaSizes, {ScreenSize} from '@helpers/mediaSizes';
import {APP_TABS} from '@lib/appColumns';
import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';
import {closeOverMusic, forgetPages, reopenPages} from '@components/plumaMusic/shell';
import type {Playlist} from '@components/plumaMusic/types';
import {AlbumStub, AppPlumaMusicArtistTab, AppPlumaMusicCollectionTab, AppPlumaMusicTab, ArtistStub} from '@components/plumaMusic/tabs';

export {AppPlumaMusicTab};

/** A page of the section to open it at */
export type MusicPage =
  {kind: 'album', item: AlbumStub} |
  {kind: 'artist', item: ArtistStub} |
  {kind: 'playlist', item: Playlist};

export {isMusicShown} from '@components/plumaMusic/schema';

/**
 * Opens the section in the slider where it was left, or goes back to its first page when it is open
 * under other tabs; then a page of it
 */
export async function openMusicTab(slider: SidebarSlider, page?: MusicPage) {
  // * a narrow screen shows one column at a time, and a chat may be over this one
  if(mediaSizes.activeScreen !== ScreenSize.large) hotReloadGuard.appImManager.selectTab(APP_TABS.CHATLIST);
  const opened = slider.getTab(AppPlumaMusicTab);
  if(opened) {
    if(page ? !await closeOverMusic() : !await slider.closeTabsUntilTab(opened)) return;
  } else if(page || !await reopenPages()) {
    forgetPages();
    await slider.createTab(AppPlumaMusicTab).open();
  }

  switch(page?.kind) {
    case 'album':
      await slider.createTab(AppPlumaMusicCollectionTab).open({type: 'album', album: page.item});
      break;
    case 'playlist':
      await slider.createTab(AppPlumaMusicCollectionTab).open({type: 'playlist', playlist: page.item});
      break;
    case 'artist':
      await slider.createTab(AppPlumaMusicArtistTab).open(page.item);
      break;
  }
}
