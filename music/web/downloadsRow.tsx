import {createEffect, on, Show} from 'solid-js';
import Row from '@components/rowTsx';
import Section from '@components/section';
import {useSuperTab} from '@components/solidJsTabs/superTabProvider';
import formatBytes from '@helpers/formatBytes';
import {i18n} from '@lib/langPack';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import rootScope from '@lib/rootScope';
import {useAppConfig} from '@stores/appState';
import {downloadsVersion} from '@components/plumaMusic/downloaded';
import {removeAllDownloads} from '@components/plumaMusic/downloadsView';
import {createLoad} from '@components/plumaMusic/loading';
import {isMusicShown} from '@components/plumaMusic/schema';
import {AppPlumaMusicDownloadsTab} from '@components/plumaMusic/tabs';

/** The downloaded music in Data and Storage: how much there is, the way to it, and to delete it all */
export default function DownloadsSection() {
  return <Show when={isMusicShown(useAppConfig())}><Inner /></Show>;
}

function Inner() {
  const [tab] = useSuperTab();
  const kept = createLoad(() => bindManagersToSession(rootScope.managers).appPlumaMusicManager.getDownloads());
  createEffect(on(downloadsVersion, () => kept.reload(), {defer: true}));
  return (
    <Section name="Pluma.Music.DownloadedMusic" caption="Pluma.Music.DownloadedMusicText">
      <Row clickable={() => void tab.slider.createTab(AppPlumaMusicDownloadsTab).open()}>
        <Row.Icon icon="note" />
        <Row.Title>{i18n('Pluma.Music.Tracks')}{': '}{kept.data()?.tracks.length ?? 0}</Row.Title>
        <Row.Subtitle>{formatBytes(kept.data()?.size ?? 0)}</Row.Subtitle>
      </Row>
      <Show when={kept.data()?.tracks.length}>
        <Row clickable={() => void removeAllDownloads()}>
          <Row.Icon icon="delete" />
          <Row.Title>{i18n('Pluma.Music.RemoveAllDownloads')}</Row.Title>
        </Row>
      </Show>
    </Section>
  );
}
