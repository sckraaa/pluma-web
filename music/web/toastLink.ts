import {hideToast, toast} from '@components/toast';
import {i18n, LangPackKey} from '@lib/langPack';
import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';
import type {MusicPage} from '@components/plumaMusic';
import styles from '@components/plumaMusic/music.module.scss';

/** Says where something was put, with a button that leads there */
export function toastWithPage(langPackKey: LangPackKey, page: MusicPage) {
  const button = document.createElement('button');
  button.type = 'button';
  button.classList.add(styles.toastButton);
  button.append(i18n('Pluma.Music.Go'));
  button.addEventListener('click', () => {
    hideToast();
    hotReloadGuard.appSidebarLeft.openMusic(page);
  });
  const content = document.createElement('span');
  content.append(i18n(langPackKey), button);
  toast(content, undefined, 5000);
}
