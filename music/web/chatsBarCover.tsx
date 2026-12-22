import {createMemo, Show} from 'solid-js';
import Cover from '@components/plumaMusic/cover';
import {getColorsOf} from '@components/plumaMusic/palette';
import player from '@components/plumaMusic/player';
import styles from '@components/plumaMusic/music.module.scss';

/** The cover of the track that plays in upstream's bar over the chats; `mid` is of its message there */
export default function ChatsBarCover(props: {mid: number}) {
  // * the queue may be on its way to the next track while the bar still has this one
  const track = createMemo(() => player.state.entries.find(({mid}) => mid === props.mid)?.track);
  return (
    <Show when={track()}>
      <Cover photo={track().cover} colors={getColorsOf(track().id)} size={32} class={styles.chatsBarCover} />
    </Show>
  );
}
