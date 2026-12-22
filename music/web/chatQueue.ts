/*
 * The music of a chat as a queue: its messages with tracks of the section and with audio files,
 * from older to newer, as upstream plays the audio files of a chat. The player starts from one
 * message and asks for its neighbours; upstream's own queue, when it comes from an audio file to a
 * track of the section, hands the playing over here.
 */

import type {Message} from '@layer';
import type {MyDocument} from '@appManagers/appDocsManager';
import getAudioTitles from '@appManagers/utils/docs/getAudioTitles';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import apiManagerProxy from '@lib/apiManagerProxy';
import rootScope from '@lib/rootScope';
import {nextMusicMid} from '@components/plumaMusic/message';
import type {MessageRef, PlayerEntry, QueueSource} from '@components/plumaMusic/playerCore';
import type {Track} from '@components/plumaMusic/types';

/** How many messages the queue asks for at once */
const PAGE = 30;
const FILE = 'file';

/** An audio file of a chat as the queue names it: no track of the section has such an id */
export function getFileTrack(doc: MyDocument): Track {
  const titles = getAudioTitles(doc);
  return {
    _: 'plumaMusicTrack',
    pFlags: {},
    id: FILE + doc.id,
    title: titles?.title || doc.file_name || '',
    performer: titles?.performer || '',
    duration: doc.duration || 0
  };
}

/** Whether the "track" is an audio file: it cannot be liked, sent or downloaded as one of the section */
export function isFileTrack(track: Track) {
  return ('' + track.id).startsWith(FILE);
}

export function toChatEntry(message: Message.message, threadId?: number): PlayerEntry | undefined {
  const {media, peerId, mid} = message;
  const source: MessageRef = {peerId, mid, threadId};
  if(media?._ === 'messageMediaPlumaTrack') {
    return {mid: nextMusicMid(), track: media.track, source, startAt: media.start_ts};
  }

  const doc = media?._ === 'messageMediaDocument' && media.document as MyDocument;
  return doc && doc.type === 'audio' ? {mid, track: getFileTrack(doc), source, message} : undefined;
}

/** The part of a page beyond the edge, in the order it plays */
export function sortPage(messages: Message.message[], edge: number, after: boolean) {
  return messages
  .filter((message) => message && (after ? message.mid > edge : message.mid < edge))
  .sort((a, b) => a.mid - b.mid);
}

export function createChatSource(threadId?: number): QueueSource {
  const {appMessagesManager} = bindManagersToSession(rootScope.managers);
  return async({source: {peerId, mid}}, after) => {
    // * the newer side is read from the message itself (SearchListLoader): the window lies on an id
    // * the storage holds, and the message is left out of the answer
    const {history, messages} = await appMessagesManager.getHistory({
      peerId,
      threadId,
      inputFilter: {_: 'inputMessagesFilterMusic'},
      offsetId: mid,
      limit: after ? 1 : PAGE,
      backLimit: after ? PAGE + 1 : 0
    });
    const found = messages ?? history.map((mid) => apiManagerProxy.getMessageByPeer(peerId, mid));
    return sortPage(found as Message.message[], mid, after)
    .map((message) => toChatEntry(message, threadId))
    .filter(Boolean);
  };
}
