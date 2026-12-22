import type {LangPackKey} from '@lib/langPack';

/** What a failed request of the section means to the user */
export type MusicError = 'preparing' | 'gone' | 'unavailable' | 'failed';

export function getErrorType(err: unknown): string {
  return (err as ApiError)?.type ?? '';
}

export function toMusicError(err: unknown): MusicError {
  switch(getErrorType(err)) {
    case 'MUSIC_TRACK_PREPARING':
      return 'preparing';
    // * the source has lost the track, or the registry never had it
    case 'MUSIC_TRACK_UNAVAILABLE':
    case 'MUSIC_TRACK_INVALID':
      return 'gone';
    case 'MUSIC_UNAVAILABLE':
      return 'unavailable';
    default:
      return 'failed';
  }
}

/** The text of a track that did not start */
export const PLAY_ERROR_KEYS: Record<MusicError, LangPackKey> = {
  preparing: 'Pluma.Music.PreparingLong',
  gone: 'Pluma.Music.TrackUnavailable',
  unavailable: 'Pluma.Music.Unavailable',
  failed: 'Pluma.Music.PlayFailed'
};

/** The text of a screen that did not load */
export function getLoadErrorKey(err: unknown): LangPackKey {
  return toMusicError(err) === 'unavailable' ? 'Pluma.Music.Unavailable' : 'Pluma.Music.LoadFailed';
}
