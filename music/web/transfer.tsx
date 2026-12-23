/*
 * Moving playlists and liked tracks here from another service (task 166 of the server repository): the
 * whole library after a sign-in, one list by its link, or lists by a file. The server does it, with no
 * tab open too.
 */

import {createEffect, createSignal, For, on, onCleanup, Show} from 'solid-js';
import {ButtonIconTsx} from '@components/buttonIconTsx';
import {IconTsx} from '@components/iconTsx';
import InputField from '@components/inputField';
import PopupElement, {createPopup} from '@components/popups/indexTsx';
import {PreloaderTsx} from '@components/putPreloader';
import Row from '@components/rowTsx';
import {toastNew} from '@components/toast';
import requestFile from '@helpers/files/requestFile';
import {subscribeOn} from '@helpers/solid/subscribeOn';
import classNames from '@helpers/string/classNames';
import type {PlumaMusicTransfer} from '@layer';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import appDownloadManager from '@lib/appDownloadManager';
import I18n, {i18n, LangPackKey} from '@lib/langPack';
import {logger} from '@lib/logger';
import rootScope from '@lib/rootScope';
import {ShelfTitle} from '@components/plumaMusic/cards';
import Cover from '@components/plumaMusic/cover';
import {getErrorType} from '@components/plumaMusic/errors';
import OwnCover from '@components/plumaMusic/ownCover';
import {getColorsAt} from '@components/plumaMusic/palette';
import {MusicScreen, TAB_INDEX, useMusicNavigation} from '@components/plumaMusic/screen';
import {openSignIn, readCount, reading} from '@components/plumaMusic/signIn';
import type {Playlist} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/music.module.scss';

const log = logger('PLUMA-MUSIC-TRANSFER');
/** How often the lists on their way are asked for */
const EVERY = 3000;
/** The server draws the cover of a playlist a little after its last track came; it is asked for this many times */
const COVER_TRIES = 5;
/** The most the server reads of a file */
const MAX_FILE = 32 * 1024 * 1024;

const SERVICES: Record<string, LangPackKey> = {
  youtube: 'Pluma.Music.TransferYouTubeMusic',
  spotify: 'Pluma.Music.TransferSpotify'
};

const ERRORS: Record<string, LangPackKey> = {
  MUSIC_TRANSFER_LINK_INVALID: 'Pluma.Music.TransferLinkInvalid',
  MUSIC_TRANSFER_FILE_INVALID: 'Pluma.Music.TransferFileInvalid',
  MUSIC_TRANSFERS_TOO_MUCH: 'Pluma.Music.TransferTooMany',
  MUSIC_UNAVAILABLE: 'Pluma.Music.Unavailable'
};

const tellFailure = (err: unknown) => {
  log.error('the transfer did not start', err);
  toastNew({langPackKey: ERRORS[getErrorType(err)] ?? 'Pluma.Music.ActionFailed'});
};

export default function Transfer() {
  const navigation = useMusicNavigation();
  // * a transfer goes to the account the page was opened in
  const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
  const [list, setList] = createSignal<PlumaMusicTransfer[]>([]);
  const [isSending, setIsSending] = createSignal(false);
  const [services, setServices] = createSignal<string[]>([]);

  let timer: number, moved: number, coverTries = 0, isClosed = false;
  onCleanup(() => {
    isClosed = true;
    clearTimeout(timer);
  });
  const later = () => {
    clearTimeout(timer);
    if(!isClosed) timer = window.setTimeout(load, EVERY);
  };
  const show = (transfers: PlumaMusicTransfer[]) => {
    if(isClosed) return;
    setList(transfers);
    const before = moved;
    moved = transfers.reduce((sum, {moved}) => sum + moved, 0);
    if(before !== undefined && moved > before) appPlumaMusicManager.libraryChanged();
    if(transfers.some(({pFlags}) => !pFlags.done)) {
      coverTries = 0;
      later();
    } else if(coverTries < COVER_TRIES && transfers.some(({moved, playlist}) => moved && playlist && !playlist.cover)) {
      ++coverTries;
      later();
    }
  };
  const load = async() => {
    try {
      show(await appPlumaMusicManager.getTransfers());
    } catch(err) {
      log.warn('the transfers did not load', err);
      later();
    }
  };
  // * at once, and when a library has been read
  createEffect(on(readCount, load));
  appPlumaMusicManager.getSignInServices().then(
    (services) => !isClosed && setServices(services.filter((service) => SERVICES[service])),
    (err) => log.warn('the services did not load', err)
  );

  const start = async(from: () => MaybePromise<Parameters<typeof appPlumaMusicManager.startTransfer>[0]>) => {
    if(isSending()) return;
    setIsSending(true);
    try {
      const transfers = await appPlumaMusicManager.startTransfer(await from());
      coverTries = 0;
      show(transfers);
      return true;
    } catch(err) {
      tellFailure(err);
    } finally {
      setIsSending(false);
    }
  };

  const link = new InputField({label: 'Pluma.Music.TransferLink', plainText: true, withLinebreaks: false});
  const sendLink = async() => {
    const value = link.value.trim();
    if(!value) {
      link.input.focus();
      return;
    }

    if(await start(() => ({link: value}))) link.setValueSilently('');
  };
  subscribeOn(link.input)('keydown', (e) => {
    if((e as KeyboardEvent).key !== 'Enter') return;
    e.preventDefault();
    sendLink();
  });

  const chooseFile = async() => {
    let file: File;
    try {
      file = await requestFile('.csv,.json,.zip,.txt,text/csv,text/plain,application/json,application/zip');
    } catch(err) {
      return; // * nothing was chosen
    }

    if(!file.size || file.size > MAX_FILE) {
      toastNew({langPackKey: 'Pluma.Music.TransferFileInvalid'});
      return;
    }

    start(async() => ({file: await appDownloadManager.upload(file, file.name)}));
  };

  const open = ({playlist}: PlumaMusicTransfer) => {
    if(playlist) navigation.openCollection({type: 'playlist', playlist: playlist as Playlist});
    else navigation.openLibrary('tracks');
  };
  const remove = async({id}: PlumaMusicTransfer) => {
    try {
      await appPlumaMusicManager.deleteTransfer(id);
    } catch(err) {
      log.error('the transfer was not removed', err);
      toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
    }

    load();
  };
  const showMissing = async({id}: PlumaMusicTransfer) => {
    try {
      openMissing(await appPlumaMusicManager.getTransferMissing(id));
    } catch(err) {
      log.error('what is missing did not load', err);
      toastNew({langPackKey: 'Pluma.Music.LoadFailed'});
    }
  };

  const TransferRow = (props: {transfer: PlumaMusicTransfer, index: number}) => {
    const transfer = () => props.transfer;
    const playlist = () => transfer().playlist as Playlist | undefined;
    const isDone = () => !!transfer().pFlags.done;
    const total = () => Math.max(transfer().listed, transfer().total);
    let openMenu: (e: MouseEvent) => void;
    return (
      <Row
        class={styles.row}
        clickable={() => open(transfer())}
        contextMenu={{buttons: [{
          icon: 'list',
          text: 'Pluma.Music.TransferOpen',
          onClick: () => open(transfer())
        }, {
          icon: 'help',
          text: 'Pluma.Music.TransferMissing',
          onClick: () => void showMissing(transfer()),
          verify: () => !!transfer().missing
        }, {
          icon: 'delete',
          text: 'Pluma.Music.TransferForget',
          danger: true,
          onClick: () => void remove(transfer()),
          verify: isDone
        }, {
          icon: 'close',
          text: 'Pluma.Music.TransferStop',
          danger: true,
          onClick: () => void remove(transfer()),
          verify: () => !isDone()
        }]}}
        openContextMenuRef={(open) => openMenu = open as typeof openMenu}
      >
        <Row.Media class={styles.rowMedia}>
          <Show when={playlist()} fallback={<OwnCover name="liked" />}>
            <Cover photo={playlist().cover} colors={getColorsAt('playlists', props.index)} size={48} />
          </Show>
        </Row.Media>
        <Row.Title class={styles.rowTitle}>
          <span class={styles.rowTitleText} dir="auto">{playlist()?.title ?? i18n('Pluma.Music.Liked')}</span>
        </Row.Title>
        <Row.Subtitle class={classNames(styles.rowTitleText, styles.transferState)}>
          {i18n('Pluma.Music.TransferMoved')}{': '}{transfer().moved}{' / '}{total()}
          <Show when={transfer().missing}>{' · '}{i18n('Pluma.Music.TransferMissing')}{': '}{transfer().missing}</Show>
          <Show when={!isDone()}>
            <progress
              class={styles.transferLine}
              value={Math.min(transfer().moved + transfer().missing, transfer().total)}
              max={Math.max(1, transfer().total)}
            />
          </Show>
        </Row.Subtitle>
        <Row.RightContent class={styles.rowRight}>
          <ButtonIconTsx
            icon="more"
            class={styles.more}
            tabIndex={TAB_INDEX}
            aria-haspopup="menu"
            aria-label={I18n.format('MultiAccount.More', true)}
            onClick={(e) => {
              e.stopPropagation();
              openMenu?.(e);
            }}
          />
        </Row.RightContent>
      </Row>
    );
  };

  const Way = (props: {icon: Icon, title: LangPackKey, isBusy?: boolean, onClick: () => void}) => (
    <Row class={styles.part} disabled={isSending() || !!reading()} clickable={() => props.onClick()}>
      <Row.Icon icon={props.icon} noBackground class={styles.partIcon} />
      <Row.Title class={styles.addTitle}>{i18n(props.title)}</Row.Title>
      <Show when={props.isBusy}><Row.RightContent><PreloaderTsx class={styles.markPreloader} /></Row.RightContent></Show>
    </Row>
  );

  return (
    <MusicScreen titled>
      <div class={styles.transfer}>
        <Show when={services().length}>
          <For each={services()}>{(service) => (
            <Way icon="add" title={SERVICES[service]} isBusy={reading() === service} onClick={() => openSignIn(service).catch(tellFailure)} />
          )}</For>
          <p class={styles.note}>{i18n(reading() ? 'Pluma.Music.TransferSignInReading' : 'Pluma.Music.TransferSignInText')}</p>
        </Show>
        <p class={styles.note}>{i18n('Pluma.Music.TransferText')}</p>
        <div class={styles.transferLink}>
          {link.container}
          <button
            type="button"
            class={classNames('btn-primary btn-color-primary', styles.transferStart)}
            tabIndex={TAB_INDEX}
            disabled={isSending() || !!reading()}
            onClick={sendLink}
          >
            <Show when={!isSending()} fallback={<PreloaderTsx class={styles.markPreloader} />}>{i18n('Pluma.Music.TransferStart')}</Show>
          </button>
        </div>
        <Way icon="document" title="Pluma.Music.TransferFile" onClick={chooseFile} />
        <p class={styles.note}>{i18n('Pluma.Music.TransferFileText')}</p>
        <Show when={list().length}>
          <ShelfTitle title="Pluma.Music.Transfers" />
          <For each={list()}>{(transfer, index) => <TransferRow transfer={transfer} index={index()} />}</For>
          <Show when={list().some(({listed, total}) => listed > total)}><p class={styles.note}>{i18n('Pluma.Music.TransferPartial')}</p></Show>
          <Show when={list().some(({pFlags}) => !pFlags.done)}><p class={styles.note}>{i18n('Pluma.Music.TransfersText')}</p></Show>
        </Show>
      </div>
    </MusicScreen>
  );
}

/** The tracks of a list the catalog does not have */
function openMissing(names: string[]) {
  createPopup(() => (
    <PopupElement class={styles.picker} closable>
      <PopupElement.Header>
        <PopupElement.CloseButton />
        <PopupElement.Title title="Pluma.Music.TransferMissing" />
      </PopupElement.Header>
      <PopupElement.Body class={styles.pickerBody}>
        <PopupElement.Scrollable>
          <For each={names}>{(name) => <div class={styles.missing} dir="auto">{name}</div>}</For>
        </PopupElement.Scrollable>
      </PopupElement.Body>
    </PopupElement>
  ));
}
