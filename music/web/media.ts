/*
 * The section's media in a message of a chat (ADR 0077 of the server repository, sections 6 and 7),
 * for the workers and for the tabs: what a message says in a line of text, and what is sent for it.
 */

import type {InputMedia, MessageMedia} from '@layer';
import type {Album, Playlist, Track} from '@components/plumaMusic/types';

export type TrackMedia = MessageMedia.messageMediaPlumaTrack;
export type MusicMedia = TrackMedia | MessageMedia.messageMediaPlumaAlbum | MessageMedia.messageMediaPlumaPlaylist;

/** What the user sends to a chat */
export type MusicItem =
  {kind: 'track', item: Track} |
  {kind: 'album', item: Album} |
  {kind: 'playlist', item: Playlist};

export function isMusicMedia(media: MessageMedia): media is MusicMedia {
  return media?._ === 'messageMediaPlumaTrack' || media?._ === 'messageMediaPlumaAlbum' || media?._ === 'messageMediaPlumaPlaylist';
}

/** The media of a message with the item, to draw it before the server answers */
export function makeMusicMedia({kind, item}: MusicItem, startAt?: number): MusicMedia {
  switch(kind) {
    case 'track':
      return {_: 'messageMediaPlumaTrack', track: item, start_ts: startAt};
    case 'album':
      return {_: 'messageMediaPlumaAlbum', album: item};
    case 'playlist':
      return {_: 'messageMediaPlumaPlaylist', playlist: item};
  }
}

export function getMusicItem(media: MusicMedia): MusicItem {
  switch(media._) {
    case 'messageMediaPlumaTrack':
      return {kind: 'track', item: media.track};
    case 'messageMediaPlumaAlbum':
      return {kind: 'album', item: media.album};
    case 'messageMediaPlumaPlaylist':
      return {kind: 'playlist', item: media.playlist};
  }
}

/** The media as it is sent: the server makes the rest of it from the id */
export function getMusicInput(media: MusicMedia): InputMedia {
  switch(media._) {
    case 'messageMediaPlumaTrack':
      return {_: 'inputMediaPlumaTrack', id: media.track.id, start_ts: media.start_ts};
    case 'messageMediaPlumaAlbum':
      return {_: 'inputMediaPlumaAlbum', id: media.album.id};
    case 'messageMediaPlumaPlaylist': {
      const {id, access_hash} = media.playlist;
      return {_: 'inputMediaPlumaPlaylist', playlist: {_: 'inputPlumaMusicPlaylist', id, access_hash}};
    }
  }
}

const MARKS: Record<MusicMedia['_'], string> = {
  messageMediaPlumaTrack: '🎵',
  messageMediaPlumaAlbum: '💿',
  messageMediaPlumaPlaylist: '🎶'
};

/** What the message is called in the list of chats, in a reply and in a notification */
export function getMusicName(media: MusicMedia, plain?: boolean) {
  const {item} = getMusicItem(media);
  const name = [(item as Track).performer, item.title].filter(Boolean).join(' — ');
  return plain ? MARKS[media._] + ' ' + name : name;
}

/** Its mark there, a glyph of the app's font */
export function getMusicIcon(media: MusicMedia): Icon {
  switch(media._) {
    case 'messageMediaPlumaTrack': return 'music_filled';
    case 'messageMediaPlumaAlbum': return 'data';
    case 'messageMediaPlumaPlaylist': return 'list';
  }
}
