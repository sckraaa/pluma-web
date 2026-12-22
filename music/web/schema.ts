/*
 * What this build says of the Music section's schema (ADR 0077 of the server repository, sections
 * 6 and 8). The constructors and the methods themselves are music/pluma_own.tl of pluma-web, which
 * ci/patch.py adds to lib/mtproto/schema.ts and layer.d.ts.
 */

import type {JSONObjectValue} from '@layer';

/**
 * The version of the capability "music" the build declares to the server. The server sends the
 * section's constructors only to a session that declares it, so it stays 0, which declares nothing,
 * until the app shows a track, an album and a playlist in a message; task 156 of the server
 * repository makes it 1. A state kept by a build of another version has its chats loaded anew
 * (loadState.ts), as their last messages may be ones the server hid from it.
 */
export const MUSIC_CAPABILITY: number = 0;

/** The capability in the params of initConnection (networker.ts); nothing without one */
export function getMusicInitParams(capability = MUSIC_CAPABILITY): JSONObjectValue[] {
  return capability > 0 ? [{
    _: 'jsonObjectValue',
    key: 'pluma_music',
    value: {_: 'jsonNumber', value: capability}
  }] : [];
}

/**
 * Whether the app shows the section: the server turns it on with the key pluma_music of the app
 * config, and answers its methods only to a session that declared the capability.
 */
export function isMusicShown(appConfig: object | undefined, capability = MUSIC_CAPABILITY): boolean {
  return capability > 0 && !!(appConfig as {pluma_music?: boolean | number} | undefined)?.pluma_music;
}
