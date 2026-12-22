import {avatarNew} from '@components/avatarNew';
import type SliderSuperTab from '@components/sliderTab';
import {AppSettingsTab} from '@components/solidJsTabs/tabs';
import {attachClickEvent} from '@helpers/dom/clickEvent';
import I18n from '@lib/langPack';
import Modes from '@config/modes';
import rootScope from '@lib/rootScope';
import styles from '@components/plumaMusic/music.module.scss';

/** The user's own profile, which is the head of Settings in this app, at the end of a page's header */
export function appendProfile(tab: SliderSuperTab) {
  const profile = document.createElement('button');
  profile.type = 'button';
  profile.classList.add(styles.profile);
  profile.tabIndex = Modes.a11y ? 0 : -1;
  profile.setAttribute('aria-label', I18n.format('Pluma.Music.MyProfile', true));
  profile.append(avatarNew({middleware: tab.middlewareHelper.get(), peerId: rootScope.myId, size: 36}).node);
  attachClickEvent(profile, () => {
    // * over a page in a wide window it is open already
    if(!tab.slider.getTab(AppSettingsTab)) tab.slider.createTab(AppSettingsTab).open();
  }, {listenerSetter: tab.listenerSetter});
  tab.header.append(profile);
}
