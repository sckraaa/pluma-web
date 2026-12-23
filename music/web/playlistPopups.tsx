import {createEffect, createSignal, For, Show} from 'solid-js';
import {mediaEditorResultToAvatarPayload} from '@components/avatarEdit';
import {IconTsx} from '@components/iconTsx';
import InputField from '@components/inputField';
import PopupElement, {createPopup, usePopupContext} from '@components/popups/indexTsx';
import Row from '@components/rowTsx';
import {toastNew} from '@components/toast';
import {getFileAndOpenEditor} from '@helpers/getFileAndOpenEditor';
import {subscribeOn} from '@helpers/solid/subscribeOn';
import {i18n} from '@lib/langPack';
import {logger} from '@lib/logger';
import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';
import rootScope from '@lib/rootScope';
import Cover from '@components/plumaMusic/cover';
import {createPaged} from '@components/plumaMusic/loading';
import {getColorsAt} from '@components/plumaMusic/palette';
import {LoadError, Loading} from '@components/plumaMusic/screen';
import {toastWithPage} from '@components/plumaMusic/toastLink';
import type {Playlist, Track} from '@components/plumaMusic/types';
import styles from '@components/plumaMusic/music.module.scss';

const log = logger('PLUMA-MUSIC-PLAYLISTS');
/** The server's limits of a name and a description */
const TITLE_LENGTH = 128;
const ABOUT_LENGTH = 255;

/** Asks for the name and the description of a playlist; `save` keeps the window up until it is done */
function showPlaylistForm(options: {playlist?: Playlist, save: (title: string, about: string) => Promise<unknown>}) {
  createPopup(() => {
    const titleField = new InputField({
      label: 'Pluma.Music.PlaylistName',
      maxLength: TITLE_LENGTH,
      required: true,
      plainText: true,
      withLinebreaks: false
    });
    const aboutField = new InputField({
      label: 'Pluma.Music.PlaylistAbout',
      maxLength: ABOUT_LENGTH,
      plainText: true,
      withLinebreaks: false
    });
    if(options.playlist) {
      titleField.setValueSilently(options.playlist.title);
      aboutField.setValueSilently(options.playlist.about ?? '');
    }

    const [valid, setValid] = createSignal(false);
    const update = () => setValid(titleField.isValid() && !!titleField.value.trim() && aboutField.isValid());
    subscribeOn(titleField.input)('input', update);
    subscribeOn(aboutField.input)('input', update);
    update();

    const Fields = () => {
      const popup = usePopupContext();
      createEffect(() => {
        if(!popup.shown()) return;
        // * the window takes the focus from the field before it as it opens; this one's comes after
        queueMicrotask(() => {
          if(popup.destroyed || !popup.shown()) return;
          titleField.input.focus();
          titleField.select();
        });
      });
      return <div class={styles.formFields}>{titleField.container}{aboutField.container}</div>;
    };

    return (
      <PopupElement class={styles.form} closable>
        <PopupElement.Header>
          <PopupElement.CloseButton />
          <PopupElement.Title title={options.playlist ? 'Pluma.Music.EditPlaylist' : 'Pluma.Music.NewPlaylist'} />
        </PopupElement.Header>
        <PopupElement.Body>
          <Fields />
        </PopupElement.Body>
        <PopupElement.Footer>
          <PopupElement.FooterButton
            confirm
            disabled={!valid()}
            langKey={options.playlist ? 'Save' : 'Create'}
            callback={async() => {
              try {
                await options.save(titleField.value.trim(), aboutField.value.trim());
              } catch(err) {
                log.error('the playlist was not saved', err);
                toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
                return false;
              }
            }}
          />
        </PopupElement.Footer>
      </PopupElement>
    );
  });
}

export function showNewPlaylist(tracks: Track[] = [], {appPlumaMusicManager} = bindManagersToSession(rootScope.managers)) {
  showPlaylistForm({
    save: async(title, about) => {
      const playlist = await appPlumaMusicManager.createPlaylist(title, about, tracks.map(({id}) => id));
      if(tracks.length) toastWithPage('Pluma.Music.AddedToPlaylist', {kind: 'playlist', item: playlist});
    }
  });
}

export function showEditPlaylist(playlist: Playlist) {
  const {appPlumaMusicManager} = bindManagersToSession(rootScope.managers);
  showPlaylistForm({
    playlist,
    save: (title, about) => appPlumaMusicManager.editPlaylist(playlist, {title, about})
  });
}

/** Asks for a picture, cut to a square, and puts it on a playlist of the user's own */
export function choosePlaylistCover(playlist: Playlist, onChange: (playlist: Playlist) => void) {
  const managers = bindManagersToSession(rootScope.managers);
  getFileAndOpenEditor({
    isEditingForAvatar: true,
    onFinish: async({editorResult}) => {
      editorResult.animatedPreview?.remove();
      try {
        const {file} = await mediaEditorResultToAvatarPayload(editorResult, 'cover', managers);
        onChange(await managers.appPlumaMusicManager.setPlaylistCover(playlist, await file()));
        toastNew({langPackKey: 'Pluma.Music.CoverChanged'});
      } catch(err) {
        log.error('the cover was not set', err);
        toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
      }
    }
  });
}

/** Takes the user's own picture off a playlist: the server draws its cover of the tracks again */
export async function resetPlaylistCover(playlist: Playlist, onChange: (playlist: Playlist) => void) {
  try {
    onChange(await bindManagersToSession(rootScope.managers).appPlumaMusicManager.setPlaylistCover(playlist));
    toastNew({langPackKey: 'Pluma.Music.CoverChanged'});
  } catch(err) {
    log.error('the cover was not taken off', err);
    toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
  }
}

/** Puts tracks into one of the user's own playlists, or into a new one */
export default function showPlaylistPicker(getTracks: () => MaybePromise<Track[]>) {
  const managers = bindManagersToSession(rootScope.managers);
  const run = async(use: (tracks: Track[]) => MaybePromise<unknown>) => {
    try {
      await use(await getTracks());
    } catch(err) {
      log.error('the tracks were not added', err);
      toastNew({langPackKey: 'Pluma.Music.ActionFailed'});
    }
  };

  const add = (playlist: Playlist) => run(async(tracks) => {
    const edited = await managers.appPlumaMusicManager.editPlaylist(playlist, {add: tracks.map(({id}) => id)});
    toastWithPage('Pluma.Music.AddedToPlaylist', {kind: 'playlist', item: edited});
  });

  const List = () => {
    const popup = usePopupContext();
    const playlists = createPaged<Playlist>(async(offset) => {
      const page = await managers.appPlumaMusicManager.getLibrary('playlists', offset, 100);
      return {items: page.playlists, next: page.nextOffset};
    });
    const own = () => playlists.items().filter(({pFlags}) => pFlags.creator);

    return (
      <PopupElement.Scrollable onScrolledBottom={playlists.loadMore}>
        <Row
          class={styles.row}
          clickable={() => {
            popup.hide();
            run((tracks) => showNewPlaylist(tracks, managers));
          }}
        >
          <Row.Media class={styles.rowMedia}><div class={styles.addCover}><IconTsx icon="plus" /></div></Row.Media>
          <Row.Title class={styles.addTitle}>{i18n('Pluma.Music.NewPlaylist')}</Row.Title>
        </Row>
        <For each={own()}>{(playlist, index) => (
          <Row
            class={styles.row}
            clickable={() => {
              popup.hide();
              add(playlist);
            }}
          >
            <Row.Media class={styles.rowMedia}>
              <Cover photo={playlist.cover} colors={getColorsAt('playlists', index())} size={48} />
            </Row.Media>
            <Row.Title><span dir="auto">{playlist.title}</span></Row.Title>
          </Row>
        )}</For>
        <Show when={playlists.error()} fallback={<Show when={!playlists.loaded()}><Loading /></Show>}>
          <LoadError error={playlists.error()} onRetry={playlists.retry} />
        </Show>
      </PopupElement.Scrollable>
    );
  };

  createPopup(() => (
    <PopupElement class={styles.picker} closable>
      <PopupElement.Header>
        <PopupElement.CloseButton />
        <PopupElement.Title title="Pluma.Music.AddToPlaylist" />
      </PopupElement.Header>
      <PopupElement.Body class={styles.pickerBody}>
        <List />
      </PopupElement.Body>
    </PopupElement>
  ));
}
