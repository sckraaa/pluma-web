import {IconTsx} from '@components/iconTsx';
import classNames from '@helpers/string/classNames';
import {FAMILIES} from '@components/plumaMusic/palette';
import styles from '@components/plumaMusic/music.module.scss';

/** The playlists the section keeps itself: what the user likes, has listened to, and has in this browser */
export type OwnPlaylist = 'liked' | 'recent' | 'downloads';

const LOOKS: Record<OwnPlaylist, {icon: Icon, colors: number}> = {
  liked: {icon: 'reactions_filled', colors: 5},
  recent: {icon: 'recent', colors: 2},
  downloads: {icon: 'download', colors: 4}
};

export default function OwnCover(props: {name: OwnPlaylist, class?: string}) {
  const colors = () => FAMILIES[LOOKS[props.name].colors];
  return (
    <div
      class={classNames(styles.cover, props.class)}
      style={{'--cover-from': colors()[0], '--cover-to': colors()[1], '--cover-light': colors()[2]}}
      aria-hidden="true"
    >
      <IconTsx icon={LOOKS[props.name].icon} class={styles.coverIcon} />
    </div>
  );
}
