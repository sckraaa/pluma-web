import {createEffect, createSignal, onCleanup} from 'solid-js';
import createMediaProgressTicker from '@helpers/mediaProgressTicker';
import throttleWithRaf from '@helpers/schedulers/throttleWithRaf';
import player from '@components/plumaMusic/player';

/**
 * Where the current track is, in seconds, for what shows it. `bar` is as wide as the whole track: the
 * time comes as often as it has a pixel to move or the clock a second to turn. While `isWanted` is
 * not so nothing is followed: a chat has many tracks, and one plays.
 */
export function createPlayerTime(bar?: () => HTMLElement, isWanted?: () => boolean) {
  const [time, setTime] = createSignal(player.time);
  createEffect(() => {
    if(isWanted && !isWanted()) return;
    // * a place chosen before there is a media to rewind (`startsAt`) is shown too
    const {media, status, index, startsAt} = player.state;
    void [index, startsAt];
    setTime(player.time);
    if(!media) return;

    const update = () => setTime(media.currentTime);
    // * paused, it still moves when it is rewound
    const onTime = throttleWithRaf(update);
    media.addEventListener('timeupdate', onTime);
    onCleanup(() => media.removeEventListener('timeupdate', onTime));
    if(status !== 'playing') return;
    const ticker = createMediaProgressTicker(media, bar?.(), update);
    ticker.start();
    onCleanup(() => ticker.stop());
  });
  return time;
}
