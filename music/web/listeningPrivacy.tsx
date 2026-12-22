import privacyTab from '@components/sidebarLeft/tabs/privacy/privacyTab';
import PrivacySection from '@components/privacySection';
import type {LangPackKey} from '@lib/langPack';

const caption: LangPackKey = 'Pluma.Music.ListeningPrivacyText';

/** "What I'm listening to": a key of its own, apart from the music of the profile; everybody sees it by default */
export default privacyTab('privacy-pluma-listening', (tab) => {
  new PrivacySection({
    tab,
    title: 'Pluma.Music.ListeningPrivacyWho',
    inputKey: 'inputPrivacyKeyPlumaListening',
    captions: [caption, caption, caption],
    exceptionTexts: ['PrivacySettingsController.NeverAllow', 'PrivacySettingsController.AlwaysAllow'],
    appendTo: tab.scrollable,
    managers: tab.managers
  });
});
