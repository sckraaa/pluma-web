# Pluma for the web

Builds of the official Telegram web client Web K ([morethanwords/tweb](https://github.com/morethanwords/tweb)) for a [Pluma](https://github.com/sckraaa/pluma) server, a self-hosted Telegram-compatible server. This project is not affiliated with Telegram.

The repository holds no copy of the app's code. CI fetches the upstream commit pinned in [`upstream.env`](upstream.env), patches it with [`ci/patch.py`](ci/patch.py) and builds the static site. Every edit must match the upstream source exactly. If an update moves any of the edited places, the build fails; it never quietly produces a client that talks to Telegram.

## Upstream

tweb has no releases, so Pluma pins a commit: [`aa74832e`](https://github.com/morethanwords/tweb/commit/aa74832ed1976008d1ad1859d0b0cd671e75a7bd) of 2026-11-08 (version 2.3 (686)), whose MTProto schema (`src/lib/mtproto/schema.ts`) is layer 233, a layer the server speaks.

The server serves layer 233 alongside 228: clients of either layer work against it at the same time, so the commit does not have to be the last of an old layer.

## What the patch changes

- **Server.** One WebSocket URL, `wss://<host>/apiws`, serves every datacenter, connection type (client, download, upload) and mode (test, premium). The sign-in page does not warm up connections to datacenters 2–5: the server is datacenter 1, the only one.
- **No HTTP transport.** tweb can also carry MTProto over HTTP: as an alternative and, in its default build, as the transport it starts on. The Pluma gateway takes MTProto over WebSocket only, so the build switches tweb's HTTP transport off (`.env.production.local`, which Vite reads after upstream's `.env`), and the patch removes its Telegram addresses. Every connection, uploads included, goes over WebSocket.
- **Server key.** The server's RSA key, as tweb's hex modulus and exponent, replaces Telegram's production and test keys.
- **App identity.** The app uses Pluma's `api_id`/`api_hash` ([`config/app.env`](config/app.env)); the page title and the installed web app are "Pluma".
- **Brand.** Pluma's name, icons, `plm://` links and colours instead of Telegram's ([Branding](#branding)).
- **Birthdays.** The banner above the chat list when contacts have a birthday today shows although Pluma sells no Premium (upstream hides it then), and it leads to the chat, not to a gift: the contact's chat or, when several have a birthday today, the list of them, where the one picked opens their chat, the way a tap in the chat list opens it. It reads "Send message" where upstream's offers a gift ("Send them a Gift."); closing it hides it for the day as upstream does, without the toast that a gift can be sent later in Settings. The client takes the birthdays from `contacts.getBirthdays`, shows the banner once `help.getPromoData` has answered and unless its `dismissed_suggestions` hold `BIRTHDAY_CONTACTS_TODAY`, and tells the server of a close with `help.dismissSuggestion`. The Birthday row of a contact's profile, two taps away, offers a gift on the birthday only while Premium is for sale, as the chat's own gift entry does; otherwise it copies the date, as on any other day.
- **Tags of Saved Messages.** Every user can tag messages of Saved Messages, filter by a tag and name it, as a Premium user of Telegram can: Pluma sells no Premium. The places that sent a user without Premium to the Premium popup there ask `savedTagsAvailable()` instead, which is true; no other Premium feature opens. How many tags a message takes is the limit of reactions, which the server's `reactions_user_max_default` sets.
- **pluma.chat links.** `pluma.chat` is the app's link host, as `t.me` is Telegram's: a `pluma.chat/<username>`, `pluma.chat/+<invite>` or `pluma.chat/addstickers/<name>` link opens inside the app, as the same `t.me` link does. Only the host itself counts, not its subdomains (`web.pluma.chat` is a site, not a username, unlike `durov.t.me`). The pages of the site `pluma.chat` itself (its root, `pluma.chat/iphone`, `/android`, `/web`, `/dl/…`, `/assets/…` and the rest of `LINK_SITE_PATHS` in `ci/patch.py`) open in the browser, as any site's do. The links the client makes for the user to copy, share, see or scan are `https://pluma.chat/…`: profile and username links, message and story links, sticker and emoji sets, the QR code of a profile, a chat's public link and its field. `t.me` and `telegram.me` links stay internal, as upstream has them; links to Telegram's own (gift codes, NFT gifts, BotFather) stay `t.me`.
- **Login code screens.** The server sends the code to the person's other Pluma session or to their own Telegram, in a message from Pluma's account there; a code that did not reach Telegram the administrator issues. The code card says which: the code in Telegram (`auth.sentCodeTypeFragmentSms`) reads "Check Telegram" with a button that opens the chat with that account in the Telegram app, and "Didn't get the code?"; a code that did not reach Telegram (`auth.sentCodeTypeSms`, Pluma sends no SMS) tells how to let Telegram find the person by their number, with a button that opens that setting in the Telegram app (`tg://settings/phone_privacy`), and "Send again" after a countdown. A resend that finds the code expired goes back to the number; one the server can no longer send through Telegram (`SEND_CODE_UNAVAILABLE`) says in an alert to ask the administrator for the code and takes the link away; a flood wait shows how long to wait, and the link comes back only after it. These texts name the real Telegram and are not renamed; the two `tg://` links are the only ones the client has. A browser cannot tell whether the Telegram app is installed, so the buttons always show. Other languages take the `Pluma.Code.*` strings from the server's language pack.
- **Telegram's own services.** None are contacted (next section).
- **Large files from the server's CDN** (task 107 of the server repository, its ADR 0071). Every MTProto connection tells the server, in the `params` of `initConnection`, that the client can take files over HTTPS (`"pluma_cdn": 1`). A part of a document or a photo whose size the client knows asks with `cdn_supported` while the file may use the CDN; the server answers with a redirect whose `file_token` carries an HTTPS URL of the file's ciphertext (`"PLH1"`, the file's id, the expiry, the URL). The worker fetches 128 KB blocks of it with `Range` requests (`src/lib/appManagers/cdnHttps.ts`), with no cache, no cookies and no referrer, and follows no redirect; it accepts only a `206` that names exactly the range asked and the file's size. Each block is decrypted with the key and IV the server sent over MTProto (AES-256-CTR, bytes 12–15 of the IV the offset / 16) and checked against the server's SHA-256 of it (more of them with `upload.getCdnFileHashes`) before any byte is handed over. `403` and `410` ask the server for a new URL, three times a file at most; any other failure (another status, a wrong range or length, a wrong hash, 30 s for a request, a network failure after one retry) takes the rest of the file from the server, as before. Three transport failures in a row, each of another file, stop asking for the CDN for 10 minutes. The client never connects to the redirect's datacenter and never sends `upload.getCdnFile` or `upload.reuploadCdnFile`. Logs name the CDN's host, the status and the offset, never the URL. A development build also takes `http://` to the host of its server URL (the stand on the same machine); a build for the server takes `https://` only. The CDN must answer CORS: `Access-Control-Allow-Origin`, and `Access-Control-Expose-Headers: Content-Range`, without which the browser hides the range and every part comes from the server. The check fails when the page's own policy (`index.html`) starts restricting connections.
- **Paths to the server** (task 113 of the server repository, its ADR 0073). A build with edges knows several paths to the server: `PLUMA_SERVER_URL` and each edge's URL, and connects by no other. From some networks a path carries the first ~16 KB of a connection and then goes silent, so the client checks a path with the gateway's own probe, larger than that: on a WebSocket of its own, `req_pq_multi`, then after `resPQ` an unencrypted `pluma.probe` asking for 64 KiB (the gate) or 192 KiB (a ranking) with 20 KiB of random pad, answered by `pluma.probeData` messages of at most 16 KiB each. A path that carried something and then nothing for 1.5 s is frozen.
  - The page starts on the path of its host, or on the best path the browser remembers for its country, and probes at once: the current path and the remembered one, or else the server's path (the edges where the server's `pluma_edge` starts the country with them); the rest 0.8 s later while none has passed. The first path that carries the whole gate probe wins; the current one keeps its place when it passes within 0.8 s of it.
  - Five seconds later and every six hours a ranking probes the server's path and the current one (the other edges too where the country starts with them or the server's path is slow) and scores each: its round trip plus the time of 256 KiB at its speed, doubled for a path with two of its last four probes not clean. Another path takes over when its score is at most a quarter of the current one's, or at most 0.7 of it in two rankings a minute apart; not within 10 minutes of the last move, and not while a file is loaded or sent (2 minutes at most). A current path that fails a ranking is left at once.
  - A pong that keeps the client waiting 4 s with not a byte, the browser going online (or the reconnect link) and a new country in the app config run the race again; a launch asks the server for the app config again, for the country.
  - A move takes every connection of every account (`changeUrl` of tweb's transport); the page itself stays, with its sign-in and storage. The choice is kept in `localStorage` by country, the only thing a browser tells of its network: 16 countries, 7 days. A frozen path is out of races there for a day, a failed one for 5 minutes, unless it passes a ranking.
  - The server can change every number with `pluma_probe` of `help.getAppConfig`, and an edge its `pluma_edge` does not list is not used. A server that answers no probe leaves the client where it started until the next app config, or for `failed_ttl_s` (5 minutes) at most, since a gateway refuses a probe over its limits the same way. Logs name hosts, outcomes and times only.
- **Help section.** Settings has no FAQ and no Ask a Question: they are Telegram's site and Telegram's volunteers.
- **Premium for everyone, no sale.** The gift entries of the chat menu, the profile and the QR code screen are gone (tweb ignores `stargifts_blocked`), as are the rows of the Settings search that Settings hides. No emoji status from a menu: the server does not serve it.
- **Voice and round messages to text.** Every user has Premium, and the server transcribes for everybody (`messages.transcribeAudio`), so voice and round messages offer their text as upstream does. A view-once one offers none, also as upstream has it: the chat draws a message whose media has `ttl_seconds` as a service line (`canSeeMessageMedia`, `isDrawnAsService`) and returns before it wraps the voice row or the round video that make the button; the server refuses to transcribe it all the same. The check fails when upstream changes either.
- **No AI message editor** (task 079 of the server repository). Pluma runs no language model, so nothing offers the AI editor (rewrite, proofread, style and translate a typed message: `messages.composeMessageWithAI`, `messages.composeRichMessageWithAI`, `aicompose.*`). Neither the chat's message field nor the caption of the media popup gets the editor's context, so neither makes its AI button, and the AI button of the formatting tooltip is hidden. The check fails when upstream hands the context or makes the button anywhere else.
- **Every group call end to end** (task 094 of the server repository, its ADR 0060). A group's or a channel's video chat is encrypted end to end, as Telegram's conferences are: it is joined the way Web K joins a conference (a key of its own made in the encryption worker, a block that adds the user to the call's chain, sent with `phone.joinGroupCall` as `public_key` and `block`; the chain read and applied; every frame encrypted by `RTCRtpScriptTransform`; the emoji to compare; members who left taken off the chain with `only_left`), and it keeps a chat call's interface: the chat's admins run it, members are invited, speaker links work, it can be ended for all and new participants muted. A browser without `RTCRtpScriptTransform` cannot encrypt frames: starting or joining a call there says so ("Encrypted group calls are not supported in this browser...", the conference's string) instead.
  - Nobody joins as a channel: a member of the chain is a user. The client asks no "Join as..." question and offers no "Display me as...".
  - No RTMP streams, whose parts come from the server unencrypted: no "Stream With...", no live plate, no stream in a profile, no stream player; a link to a stream reports an error. Web K has no live stories (`stories.startLive` is in its schema only).
  - No recording: the server does not serve `phone.toggleGroupCallRecord`. A chat's call in Web K has no recording entry; the RTMP player's "Start Recording" and "Stop Recording" go.
  - Every 5 s, the first 5 s after a join, the call tells the SFU the state of its encryption over the main connection's data channel while it is open: `PlumaE2EStatus` v1 of ADR 0060, the same for every Pluma client. Exactly its fields: `colibriClass`, `v`, `seq` (from 1 for each join), `height` and `lastBlock` of sub-chain 0, `offset0` and `offset1` (the sub-chains' cursors), `error` (the tde2e code of a sticky failure), `sendEpochs`, `decryptEpochs`, `unknownEpochs`, `encrypted`, `encryptFailed` and per sender `user`, `ok`, `unknownEpoch`, `tooOld`, `duplicate`, `failed`, `lastOkMs`. Frame counters and epoch lists are what happened since the last report; lists hold at most 15, 15, 8 and 100 entries, the JSON at most 16 KiB. Never a key, a nonce, the emoji or a frame.
  - The call heals itself as ADR 0060 has it: it rejoins with a new key when tde2e fails for good (upstream left the call), when its chain stays behind the server's for more than 12 s with no block applied, on `GROUPCALL_FORBIDDEN`, and when for 15 s frames came and not one sender's decrypted. Those rejoins wait 0, 2 and 5 s plus up to 1 s at random; the fourth in 5 minutes leaves the call with "The encryption of this call keeps failing, so you left it. Join it again." (`PlumaCall.EncryptionFailed`). The rejoins of a failed transport count for nothing, as upstream has them.
  - A join `CONF_WRITE_CHAIN_INVALID` refuses (another join took the chain's height) reads the last block again and goes again on it, as ADR 0060 §5 has it since 2026-11-13: 10 refusals in a row end the join only when the last block read after each is the one the refused join was built on (the chain stands, so it is no race); while the chain moves, as when every member joins again at once after a restart of the SFU, the join goes on, for 100 attempts at most. Upstream gave up after 5 attempts whatever the chain did.
  - The check fails when upstream adds a reader of either kind of call (`isConference` for a conference's interface, `isE2e` and the worker for the crypto), a way to the join-as list, a way to the RTMP player, a way to start a stream or to record a call, or a reason to rejoin the self-healing has not sorted.
- **Calls in sage** (the owner's decision of 2026-11-12). The 1:1 call's background takes the three gradients of the palette instead of Telegram's (`#3A4A3C #4F6E52 #2C3A2D #5B7A5E` connecting, `#5B7A5E #6F8F72 #4F6E52 #7FA082` connected, `#8A5A44 #A86B4C #7A4E3B #B97A55` weak signal), and so do the group call's colours (`--gc-*`: buttons, microphone, speaking, waiting and muted states, the avatars' waves) and the call's plate over a chat, by meaning: blue and purple the connecting set, green the connected one, red and orange the weak one. The buttons that end, decline or leave a call stay red and the one that answers it green (the owner's decision of 2026-11-13): Leave of a group call keeps Telegram's `--gc-button-leave-color`, Accept of a 1:1 call Telegram's green `#5CC85E` (upstream read it from the group call's speaking colour, which is sage now), Decline and End the theme's danger colour. The state texts of a call (speaking, waiting, muted by an admin) are sage inside the call's screens only (`.popup-group-call`, `.popup-call` set `--gc-*-text-color` from the root's `--gc-call-*-text-color`, which the participants' lottie icons also read): polls and the markup's diff read the same `--gc-green/blue/red-text-color` and keep Telegram's at the root. The check fails when one of Telegram's call colours is anywhere in the sources (one it shares with something else: in a call's files or the `--gc-*` colours), the two buttons' colours included anywhere but on those buttons (`CALL_BUTTONS`), and when the root's state texts are not Telegram's or are set or the sage ones read outside a call's screen (`CALL_TEXT_SCOPES`).
- **Premium in sage** (the owner's decision of 2026-11-21). Every user has Premium and its screens stay, in Pluma's Premium gradient instead of Telegram's blue, purple and pink: `#7FA082 #5B7A5E #4F6E52` (`PREMIUM_GRADIENT`, colours of the palette; a cool hue of Telegram's is a soft sage and a warm one a deep sage, as on the other clients) for `--premium-gradient` and `--premium-color` (the popup's header, the Premium row's icon, the badges that read them), the bars and hints of the limits, the accounts limit's popup and its pin, and the gift's button. The lists of the Premium popup (the features' icons, the stories' features, the doubled limits), which Telegram steps through its hues, step through the shades of that gradient (`premium_shades`). The star at the top of the popup is upstream's in the same gradient ([Branding](#branding)). A live stream's badge in the player is not a Premium screen and keeps Telegram's gradient. The check fails when one of Telegram's Premium colours is anywhere in the sources or in the pin.
- **Updates of an open tab.** A release of the site reaches a tab that stays open within about an hour, and the operator can make a release mandatory (the owner's decision of 2026-11-13); details in [Updates of an open tab](#updates-of-an-open-tab).
- **The Music section** (task 128 of the server repository, its ADR 0077). Its code is not kept in `patch.py`: [`music/web`](music/web) holds real TypeScript and SolidJS sources, which the patch copies to `src/components/plumaMusic`; the build's typecheck compiles them with the rest (the patch checks that `tsconfig.json` leaves no part of `src` out), so a file there that does not compile fails the build. Its texts are keys of [`music/strings.json`](music/strings.json), the table of the five clients' keys (`Pluma.Music.*` here) and texts, which go into `lang.ts` in English; other languages come with the server's language pack. [`ci/music.py`](ci/music.py), the same in pluma-ios and pluma-macos, checks the catalog and the table before and after the copy: the client speaks only to Pluma, so a URL or IP address anywhere in a file, or a host name in a string, fails the patch (Pluma's own addresses would be listed in `ALLOWED_HOSTS`, empty for now); a kind of file the check has no reader for has no place in the catalog. Its tests also fail when the name of the engine behind the section appears anywhere in this repository. For now the directory holds an empty module: nothing imports it and the app does not show it.
- **No message about the new version.** Upstream's changelog files for this version name Telegram and link to `t.me`; without them the client posts nothing in the service chat.

After the edits, the sources are checked again. After the build, [`ci/check_bundle.py`](ci/check_bundle.py) reads every file of the site, source maps included: the server URL, the server key, the `api_hash`, the layer, Pluma's icons, "Sign in to Pluma" and the `plm://login` link of the QR code must be there; no Telegram datacenter address, MTProto endpoint, server key or credential may be; the code may open no WebSocket but the server's.

## What the client sends outside the server

| What | Upstream | Pluma |
|---|---|---|
| MTProto over WebSocket | `wss://kws1.web.telegram.org/apiws` and the like, one host per datacenter and connection type | the server's URL or one of its edges', and the probes of these paths (random bytes) |
| MTProto over HTTP | `https://pluto.web.telegram.org/apiw1` and the like, or `http://149.154.x.x/apiw1` | off, addresses removed |
| Session sync with t.me | scripts from `//t.me/_websync_` and `//telegram.me/_websync_` after sign-in | removed |
| Web push | subscription with the push key (VAPID) of upstream's build, or the GCM sender id of its manifest | none until the server sends web push with a key of its own; notifications while the page is open still work |
| Behaviour on web.telegram.org | Telegram's own credentials and push key; visitors from search engines sent to Web A at random | never: no host counts as Telegram's domain |
| Warming up datacenters | handshakes with datacenters 1–5 on the sign-in page | the server only |
| Large files | from the file's datacenter over MTProto (upstream never asks for a CDN) | `Range` requests to the HTTPS URL the server's redirect names (its CDN), ciphertext only; the key, the IV and the hashes come from the server |

tweb looks up no backup datacenter addresses (no DNS or Firebase records, unlike the mobile and desktop apps). The site loads nothing from other hosts: emoji, fonts, animations and sounds are part of it, files come from the server over MTProto, or from the CDN the server redirects a large file to (above). A headless browser that cannot resolve any host name but `localhost` signs in and sends messages ([Checking on a local stand](#checking-on-a-local-stand)).

Left as they are, since they need the user to act:

- links in the interface to telegram.org, t.me, fragment.com, ads.telegram.org and the like (the menu's *Telegram Features* and *Report a Bug* are gone, [Branding](#branding));
- maps.google.com, when the user opens a shared location;
- payments: card details go to the payment provider's tokenizer (Stripe, Smart Glocal) when a user pays an invoice, as in Telegram;
- location-based groups: the user's position goes to nominatim.openstreetmap.org for the address when a user creates one.

## Branding

The client looks like Pluma, not like Telegram:

- **Name.** Every "Telegram" in the built-in English strings becomes the app's name (`PLUMA_APP_NAME`): "Sign in to Pluma", "Pluma Premium", "Pluma Stars". Keys and code identifiers, the mini-app API (`window.Telegram`), storage names and the URLs of Telegram's sites stay. The patch counts the words it renames and the ones it leaves, so a new string upstream stops the build until someone has looked at it. The menu's footer reads "Pluma Web 2.3 (686)" and links to this repository; the menu loses *Telegram Features* (t.me/TelegramTips) and *Report a Bug* (bugs.telegram.org).
- **Icons and logos.** Favicons, app icons, the Safari and Windows tiles, the notification icon and badge and the logo in the middle of the QR code are Pluma's, and Telegram's screenshot leaves the manifests. The sign-in page draws the mark in the theme's text colour.
- **Links.** Pluma's apps use `plm://` where Telegram's use `tg://`, which stays with Telegram's apps installed beside them. The QR code signs in with `plm://login?token=…`; the links the client makes (bot commands, hashtags, settings, instant view, voice chats) are `plm://`, and it opens `plm://` links, not `tg://` ones. A web page cannot register `plm://` with the system (browsers take `web+` schemes only), so that is the desktop and mobile apps' part.
- **Colours.** The default light and dark themes are "graphite and sage": accent `#5B7A5E` and `#9DBB9F`, outgoing bubbles `#E3EAE2` and `#2C3A2D` (Web K draws no gradient), sage wallpapers, and dark text on the light accent of the dark theme. Themes a browser saved with an earlier build switch from Telegram's defaults to these. The *Day* and *Dark Blue* themes and the accent presets a user picks stay as upstream has them, apart from people's colours (below).
- **Verified badge.** The badge of verified accounts, groups and channels keeps Telegram's shape and, as upstream, the theme's accent: sage in Pluma's themes. Its check is what sits on the accent, white on the light theme's sage and dark on the dark theme's, as on the theme's buttons; the badge of a profile's verification row is grey with a white check, as upstream has it.
- **Service account** (task 080 of the server repository). Pluma's support account (`user.support`) reads "service account" where a user's last seen goes, not Telegram's "support": the top bar of its chat, its profile, and the lists of contacts, members and search (`getUserStatusString`). The string keeps Telegram's key, `SupportStatus`, with a new English text in `lang.ts`; every language, English too, comes from the server's language pack, which has the same key in each (`pkg/langpack/override.json` of the server). The account of service notifications keeps its own line. The check fails when upstream draws that status with another string or shows the string elsewhere.
- **People's colours.** The seven identity colours Telegram picks for a user or chat by its id, for letter avatars, names in groups and the bars of replies and link previews, stay Telegram's, except blue and cyan, in every theme, *Day* and *Dark Blue* included: blue is the palette's sage (avatars `#7FA082` to `#5B7A5E`, names `#4F6E52`, in the dark themes `#9DBB9F`), and cyan a teal without Telegram's blue (avatars `#5BCBC4` to `#2C9C98`, names `#1F8A80`, in the dark themes `#53CCC6`, the one of Telegram's Android app at night: Web K's own `#309EBA`, its one cyan for every theme, is Telegram's blue-leaning cyan). Each colour is one line of `IDENTITY_COLORS` in `ci/patch.py`.
  - Web K has one name colour per identity for every theme, so the patch gives the dark themes their own where Pluma's differ. It applies the name colours as upstream does, once the server has answered `help.getPeerColors`. An identity that answer gives colours for (`colors`, and `dark_colors` in a dark theme) takes them; one it lists without colours keeps Pluma's.
  - Colour ids 7 and above come from the server only and stay as they are. Their letter avatar is one of the seven, picked by the hue of their colour, so a blue one is sage.
  - Where Web K takes Telegram's blue avatar gradient as a plain blue, the avatar of Archived Chats and the icon of its popup, it is the sage one, under a white glyph as on letter avatars. Where it takes an identity itself as a plain colour, as for the avatars of gift boosts (blue) and the badge of a similar channel (the channel's), it follows the identity. The session icons of Settings → Devices are the accent, as the blue of every settings row icon is.

The assets come from the owner's brand kit. [`brand/src`](brand/src) holds its SVGs, two derived from the mark (a tight favicon and the QR code's logo), and upstream's Premium star with the gradient it is redrawn in; [`brand/web`](brand/web) holds the files rendered from them, at the paths of upstream's `public/`. The patch copies them over upstream's files, each checked by its SHA-256, and `ci/check_bundle.py` finds them in the site. After changing an SVG, render them again (rsvg-convert of librsvg and ImageMagick 7) and commit what changed:

```sh
brand/render.sh
```

## Configuration

Set these in the repository's *Settings → Secrets and variables → Actions → Variables*:

| Variable | |
|---|---|
| `PLUMA_SERVER_URL` | The WebSocket URL of the server's MTProto gateway: `wss://<host>/apiws`. A page served over HTTPS can open only `wss://`, so the gateway's WebSocket port (11443) sits behind the TLS proxy of the server's web site. |
| `PLUMA_RSA_PUBLIC_KEY` | The server key as a PKCS#1 PEM: `openssl rsa -in server_pkcs1.key -RSAPublicKey_out` |
| `PLUMA_EDGE_WS_URLS` | Optional: the server's edges, the hosts in front of its gateway that serve this site too (a CDN, a node in another country), as their WebSocket URLs `wss://<host>/apiws`, comma-separated, at most 4. A page loaded from an edge's host starts on that edge, from any other host on `PLUMA_SERVER_URL`, and moves to whichever of these paths carries best ([Paths to the server](#what-the-patch-changes)). Empty: no edge, no probes. |

None is a secret: every copy of the page carries them. The build prints the key's fingerprint (`server key 0x… (…)`), in hex and decimal; the decimal one must be the server's `SERVER_RSA_KEY_FINGERPRINT`.

- **No server variables set.** The build targets the development server of [`config/dev`](config/dev): the server repository's docker compose stack on the machine that runs the browser, at `ws://localhost:11443/apiws`, with the development key.
- **Some but not all set.** The build fails: `PLUMA_EDGE_WS_URLS` needs the other two, and they do not need it.

## The site

The artifact of a run, `pluma-web-<version>-<target>`, holds `pluma-web-<version>-<target>.tar.gz` (the site) and its SHA-256, and is kept for 30 days:

```sh
gh run download <run id> -n pluma-web-2.3-686-server
shasum -a 256 -c pluma-web-2.3-686-server.tar.gz.sha256
tar -xzf pluma-web-2.3-686-server.tar.gz
```

Unlike an APK, the site is not encrypted: it is static content that the server's web site serves to anyone who opens it, so the artifact discloses nothing the site does not.

Serve the directory as it is, under one path of one HTTPS origin: the page, its workers and its service worker must come from the same place. Serving it is the server's business, with the TLS proxy for `/apiws`.

On `main`, a build for the server is also published as the image `ghcr.io/sckraaa/pluma-web:<commit>`: Caddy with the site in `/srv` ([`ci/site.Dockerfile`](ci/site.Dockerfile)). The server runs it with its own Caddyfile, which adds TLS and the proxy for `/apiws` (`docker-compose.web.yaml` and `docs/ops/deployment.md` of the server repository).

## Updates of an open tab

Upstream's page asks the site's `version` every 30 minutes and shows its *Update* button in the corner of the chat list when it differs from the version the page runs (`src/components/sidebarLeft/index.ts`); the button reloads the page. Every Pluma build of one upstream commit is the same "2.3 (686)", so the patch makes the build this repository's commit instead:

- The site carries `pluma-version`, `{"build": "<commit>", "epoch": <PLUMA_REQUIRED_EPOCH>}`, and the code carries the same two values (`App.plumaBuild`, `App.plumaRequiredEpoch`). `ci/configure.sh` takes the commit from `git rev-parse HEAD`: on `main` it is the tag of the server's image. The file has no extension, so the service worker, which answers `.js`, `.json` and the like from its cache, never answers it; `fetch` asks with `cache: 'no-cache'`, so the browser checks its copy with the server every time. Nothing has to be set in the server's Caddyfile.
- The page asks every 15 minutes, and whenever it is shown again (the tab comes to the front, the window gets the focus) at least a minute after the last time. A browser slows the timers of a hidden tab, so a tab in the background asks when it comes back.
- Another build: upstream's *Update* button (its own string `Update`, in every language of the server's pack). A rollback is another build too.
- A build of a higher epoch than the page's is a **mandatory release**: the tab goes under upstream's screen of a tab that cannot go on (`src/pages/deactivatedScreen.ts`, which upstream shows when another tab runs a newer version); closing it in any way (a click, Esc, Back) reloads it, as upstream's screen of a newer version does. Its strings are Pluma's, `Pluma.Update.Required.Title` and `Pluma.Update.Required.Subtitle` (English in `lang.ts`, the other languages from the server's language pack).
- To make a release mandatory, raise `PLUMA_REQUIRED_EPOCH` in [`config/app.env`](config/app.env) by one in the change that is released, and deploy its image. Never lower it: every later build carries it, so a tab that missed that release still has to reload.

The check runs where upstream's runs: in the chat list, once the user has signed in. The sign-in page does not ask; a reload there takes the new build anyway. The check fails when upstream asks the site's `version` anywhere, when anything else asks `pluma-version`, and when `keepAsset.js` or the service worker's cached files change.

## When it builds

| Trigger | Build | Artifact |
|---|---|---|
| Push to `main` | yes | yes |
| Manual run (*Actions → web → Run workflow*) | yes | yes |
| Pull request | yes | no |
| Weekly canary | the pinned upstream on a fresh runner image | no |

The build typechecks the patched sources and bundles them with Vite, as upstream's own build does. pnpm's package store is kept in the GitHub Actions cache.

Since the repository is public, set *Settings → Actions → General → Fork pull request workflows* to require approval for all outside collaborators.

## Local build

You need Linux or macOS with git, Python 3, Node.js (`NODE_VERSION` of `upstream.env`, which CI uses, or another version the `engines` of upstream's `package.json` allow) and pnpm `PNPM_VERSION`:

```sh
ci/fetch-upstream.sh
ci/configure.sh          # the development server; set SERVER_URL and RSA_PUBLIC_KEY for another
ci/build.sh dev          # out/pluma-web-<version>-dev/ and out/pluma-web-<version>-dev.tar.gz
```

The patch applies to a fresh checkout only: to patch again, fetch the upstream again.

## Checking on a local stand

[`e2e/run.sh`](e2e/run.sh) checks the client against the server the way a user would, in headless Chromium ([Playwright](https://playwright.dev)). It needs a checkout of the server repository, Docker, Go and what the local build needs:

```sh
PLUMA_SERVER_DIR=~/pluma e2e/run.sh
```

It starts the server's e2e stand with its own throwaway key, builds the client for that stand and serves it on `localhost`. A phone on the allowlist signs in with the code from `pluma-admin`, signs up, sends a message to Saved Messages and creates a chat folder; a second browser signs in to the same account and must find the message and the folder, which only the server can have given it. Web K takes the folder limits from the server's `help.getAppConfig`: without them it creates no folder. The browser resolves no host name but `localhost`, and any request elsewhere fails the run. Screenshots of every step go to `.e2e/screenshots`; the stand and the browser's files are removed at the end.

To try the development build by hand, start the stand with the development key and the gateway's WebSocket port on 11443 (`docs/ops/clients.md` of the server repository), serve `out/pluma-web-<version>-dev/` on `localhost` (e.g. `python3 -m http.server --bind 127.0.0.1 --directory out/pluma-web-2.3-686-dev 8080`) and open it.

## Updating the upstream

1. Change `upstream.env` (commit, version, layer, toolchain). The layer must be one the server speaks.
2. Run `ci/fetch-upstream.sh` and `python3 ci/patch_test.py`: the tests apply the patch to the new commit, and their list of damage (`DAMAGE`) names the places the patch edits. The rules of the paths to the server and of who may mention everyone with "@all" run in Node.js 22.6 or later ([`ci/path_choice_test.mjs`](ci/path_choice_test.mjs), [`ci/mention_all_test.mjs`](ci/mention_all_test.mjs)); without one the tests skip them, CI never does.
3. Push. Where the upstream moved something, `ci/patch.py` names the file and the text it expected.

## License

GPL-3.0, as the upstream ([LICENSE](LICENSE)).
