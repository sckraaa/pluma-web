import type {Message} from '@layer';
import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';
import {createChatSource, toChatEntry} from '@components/plumaMusic/chatQueue';
import player from '@components/plumaMusic/player';

/** Plays the track of a message, from its timecode if it has one, among the music of its chat */
export function playMessage(message: Message.message, threadId?: number) {
  const entry = toChatEntry(message, threadId);
  if(!entry) return;
  // * one not sent yet, or scheduled, has no neighbours to ask for
  const isAlone = message.pFlags.is_outgoing || message.pFlags.is_scheduled;
  return player.playEntry(entry, isAlone ? async() => [] : createChatSource(threadId));
}

/** Shows where the current track was started from: its message, or the section */
export function openPlayingSource() {
  const source = player.currentEntry?.source;
  if(!source) return false;
  const {peerId, mid, threadId} = source;
  hotReloadGuard.appImManager.setInnerPeer({peerId, lastMsgId: mid, threadId});
  return true;
}
