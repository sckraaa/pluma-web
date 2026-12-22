import type {ButtonMenuItemOptionsVerifiable} from '@components/buttonMenu';
import {toastNew} from '@components/toast';
import {logger} from '@lib/logger';
import rootScope from '@lib/rootScope';
import {PLAY_ERROR_KEYS, toMusicError} from '@components/plumaMusic/errors';
import {downloadOf, removeDownloads, toggleDownload} from '@components/plumaMusic/downloaded';
import {isSaved, toggleSaved} from '@components/plumaMusic/library';
import player from '@components/plumaMusic/player';
import showPlaylistPicker from '@components/plumaMusic/playlistPopups';
import {shareMusic} from '@components/plumaMusic/share';
import type {PlayerNavigation} from '@components/plumaMusic/screen';
import type {MusicId, SavedItem, Track} from '@components/plumaMusic/types';

const log = logger('PLUMA-MUSIC-MENU');

/** Plays what the server's radio gives for a track, or for an artist by the id with a minus */
export async function startRadio(seed: MusicId, first?: Track) {
  try {
    const tracks = await rootScope.managers.appPlumaMusicManager.getRadio(seed);
    const queue = first ? [first, ...tracks.filter(({id}) => id !== first.id)] : tracks;
    if(!tracks.length) {
      toastNew({langPackKey: 'Pluma.Music.RadioEmpty'});
      return;
    }

    await player.playAll(queue, {radio: true});
  } catch(err) {
    log.error('the radio did not start', err);
    toastNew({langPackKey: PLAY_ERROR_KEYS[toMusicError(err)]});
  }
}

/** The server names what a radio starts from by one number: a playlist of the library is beyond the artists */
const PLAYLIST_SEEDS = 1e12;

export const startPlaylistRadio = (id: MusicId) => startRadio(-(PLAYLIST_SEEDS + +id));

export const startArtistRadio = (id: MusicId) => startRadio(-+id);

function getLibraryButtons(item: SavedItem): ButtonMenuItemOptionsVerifiable[] {
  return [{
    icon: 'reactions',
    text: 'Pluma.Music.AddToLibrary',
    onClick: () => toggleSaved(item, true, true),
    verify: () => !isSaved(item)
  }, {
    icon: 'reactions_filled',
    text: 'Pluma.Music.RemoveFromLibrary',
    onClick: () => toggleSaved(item, false, true),
    verify: () => isSaved(item)
  }];
}

/** The buttons that queue tracks or put them into a playlist, of a track or of a whole album */
export function getTracksMenu(getTracks: () => MaybePromise<Track[]>, verify = () => true): ButtonMenuItemOptionsVerifiable[] {
  const enqueue = async(next: boolean) => {
    try {
      const tracks = (await getTracks()).filter(player.canPlay);
      if(!tracks.length) {
        toastNew({langPackKey: PLAY_ERROR_KEYS.gone});
        return;
      }

      const isFirst = player.state.index < 0;
      player.enqueue(tracks, next);
      if(!isFirst) toastNew({langPackKey: next ? 'Pluma.Music.PlaysNext' : 'Pluma.Music.AddedToQueue'});
    } catch(err) {
      log.error('the tracks did not join the queue', err);
      toastNew({langPackKey: 'Pluma.Music.LoadFailed'});
    }
  };

  return [{
    icon: 'arrow_right_square',
    text: 'Pluma.Music.PlayNext',
    onClick: () => enqueue(true),
    verify
  }, {
    icon: 'list',
    text: 'Pluma.Music.AddToQueue',
    onClick: () => enqueue(false),
    verify
  }, {
    icon: 'plus',
    text: 'Pluma.Music.AddToPlaylist',
    onClick: () => showPlaylistPicker(getTracks)
  }];
}

export function getTrackMenu(
  track: Track,
  navigation: PlayerNavigation,
  options: {onRemove?: () => void} = {}
): ButtonMenuItemOptionsVerifiable[] {
  return [
    ...getTracksMenu(() => [track], () => player.canPlay(track)),
    ...getLibraryButtons({kind: 'track', item: track}),
    {
      icon: 'download',
      text: 'Pluma.Music.Download',
      onClick: () => void toggleDownload(track),
      verify: () => !downloadOf(track.id) && player.canPlay(track)
    }, {
      icon: 'delete',
      text: 'Pluma.Music.RemoveDownload',
      onClick: () => void removeDownloads([track.id]),
      verify: () => !!downloadOf(track.id)
    },
    {
      icon: 'forward',
      text: 'Pluma.Music.SendToChat',
      onClick: () => shareMusic({kind: 'track', item: track}, player.isCurrent(track.id) ? player.time : 0)
    }, {
      icon: 'livestream',
      text: 'Pluma.Music.StartRadio',
      onClick: () => startRadio(track.id, player.canPlay(track) ? track : undefined)
    }, {
      icon: 'data',
      text: 'Pluma.Music.OpenAlbum',
      onClick: () => navigation.openAlbum({id: track.album_id, title: track.album}),
      verify: () => track.album_id !== undefined
    }, {
      icon: 'user',
      text: 'Pluma.Music.OpenArtist',
      onClick: () => navigation.openArtist({id: track.artist_id, name: track.performer}),
      verify: () => track.artist_id !== undefined
    }, {
      icon: 'delete',
      text: 'Pluma.Music.RemoveFromPlaylist',
      danger: true,
      onClick: () => options.onRemove(),
      verify: () => !!options.onRemove
    }
  ];
}
