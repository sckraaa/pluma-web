import {createEffect, createSignal, on, Show} from 'solid-js';
import RadioFormTsx from '@components/radioFormTsx';
import Row from '@components/rowTsx';
import Section from '@components/section';
import {useSuperTab} from '@components/solidJsTabs/superTabProvider';
import formatBytes from '@helpers/formatBytes';
import {i18n} from '@lib/langPack';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import rootScope from '@lib/rootScope';
import {toastNew} from '@components/toast';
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

const GIGABYTE = 1024 ** 3;
const LIMITS = [0, 1, 5, 10, 50].map((count) => count * GIGABYTE);
const limitText = (limit: number) => limit ? formatBytes(limit, 0) : i18n('Pluma.Music.NoLimit');

function Inner() {
  const [tab] = useSuperTab();
  const kept = createLoad(() => bindManagersToSession(rootScope.managers).appPlumaMusicManager.getDownloads());
  const [isChoosing, setIsChoosing] = createSignal(false);
  const setLimit = async(limit: number) => {
    try {
      await bindManagersToSession(rootScope.managers).appPlumaMusicManager.setDownloadsLimit(limit);
      setIsChoosing(false);
    } catch(err) {
      toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
    }

    kept.reload();
  };
  createEffect(on(downloadsVersion, () => kept.reload(), {defer: true}));
  return (
    <Section name="Pluma.Music.DownloadedMusic" caption="Pluma.Music.DownloadedMusicText">
      <Row clickable={() => void tab.slider.createTab(AppPlumaMusicDownloadsTab).open()}>
        <Row.Icon icon="note" />
        <Row.Title>{i18n('Pluma.Music.Tracks')}{': '}{kept.data()?.tracks.length ?? 0}</Row.Title>
        <Row.Subtitle>{formatBytes(kept.data()?.size ?? 0)}</Row.Subtitle>
      </Row>
      <Row clickable={() => void setIsChoosing((value) => !value)}>
        <Row.Icon icon="data" />
        <Row.Title>{i18n('Pluma.Music.DownloadsLimit')}</Row.Title>
        <Row.Subtitle>{limitText(kept.data()?.limit ?? 0)}</Row.Subtitle>
      </Row>
      <Show when={isChoosing()}>
        <RadioFormTsx
          values={LIMITS.map((value) => ({value, textElement: limitText(value)}))}
          selected={kept.data()?.limit ?? 0}
          onChange={setLimit}
        />
      </Show>
      <Show when={kept.data()?.tracks.length}>
        <Row clickable={() => void removeAllDownloads()}>
          <Row.Icon icon="delete" />
          <Row.Title>{i18n('Pluma.Music.RemoveAllDownloads')}</Row.Title>
        </Row>
      </Show>
    </Section>
  );
}
