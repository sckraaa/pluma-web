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
 * - tabs.ts and the .tsx files: the screens.
 *
 * Sending a track, its bubble, what others listen to, clips and downloads are tasks of their own;
 * nothing here pretends to do them.
 */

import type SidebarSlider from '@components/slider';
import {AppPlumaMusicTab} from '@components/plumaMusic/tabs';

export {AppPlumaMusicTab};

export {isMusicShown} from '@components/plumaMusic/schema';

/** Opens the section in the slider, or goes back to it when it is open under other tabs */
export async function openMusicTab(slider: SidebarSlider) {
  const opened = slider.getTab(AppPlumaMusicTab);
  if(opened) {
    await slider.closeTabsUntilTab(opened);
    return;
  }

  await slider.createTab(AppPlumaMusicTab).open();
}
