#!/usr/bin/env python3
import hashlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zlib
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import check_bundle  # noqa: E402
import patch  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Telegram's production and test server keys (core.telegram.org), and the
# moduli tweb carries for them in rsaKeysManager.ts.
TELEGRAM_PROD = """-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEA6LszBcC1LGzyr992NzE0ieY+BSaOW622Aa9Bd4ZHLl+TuFQ4lo4g
5nKaMBwK/BIb9xUfg0Q29/2mgIR6Zr9krM7HjuIcCzFvDtr+L0GQjae9H0pRB2OO
62cECs5HKhT5DZ98K33vmWiLowc621dQuwKWSQKjWf50XYFw42h21P2KXUGyp2y/
+aEyZ+uVgLLQbRA1dEjSDZ2iGRy12Mk5gpYc397aYp438fsJoHIgJ2lgMv5h7WY9
t6N/byY9Nw9p21Og3AoXSL2q/2IJ1WRUhebgAdGVMlV1fkuOQoEzR7EdpqtQD9Cs
5+bfo3Nhmcyvk5ftB0WkJ9z6bNZ7yxrP8wIDAQAB
-----END RSA PUBLIC KEY-----"""

TELEGRAM_TEST = """-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAyMEdY1aR+sCR3ZSJrtztKTKqigvO/vBfqACJLZtS7QMgCGXJ6XIR
yy7mx66W0/sOFa7/1mAZtEoIokDP3ShoqF4fVNb6XeqgQfaUHd8wJpDWHcR2OFwv
plUUI1PLTktZ9uW2WE23b+ixNwJjJGwBDJPQEQFBE+vfmH0JP503wr5INS1poWg/
j25sIWeYPHYeOrFp/eXaqhISP6G+q2IeTaWTXpwZj4LzXq5YOpk4bYEQ6mvRq7D1
aHWfYmlEGepfaYR8Q0YqvvhYtMte3ITnuSJs171+GDqpdKcSwHnd6FudwGO4pcCO
j4WcDuXc2CTHgH8gFTNhp/Y8/SpDOhvn9QIDAQAB
-----END RSA PUBLIC KEY-----"""

TWEB_PROD_MODULUS = (
    "e8bb3305c0b52c6cf2afdf7637313489e63e05268e5badb601af417786472e5f"
    "93b85438968e20e6729a301c0afc121bf7151f834436f7fda680847a66bf64ac"
    "cec78ee21c0b316f0edafe2f41908da7bd1f4a5107638eeb67040ace472a14f9"
    "0d9f7c2b7def99688ba3073adb5750bb02964902a359fe745d8170e36876d4fd"
    "8a5d41b2a76cbff9a13267eb9580b2d06d10357448d20d9da2191cb5d8c93982"
    "961cdfdeda629e37f1fb09a0722027696032fe61ed663db7a37f6f263d370f69"
    "db53a0dc0a1748bdaaff6209d5645485e6e001d1953255757e4b8e42813347b1"
    "1da6ab500fd0ace7e6dfa3736199ccaf9397ed0745a427dcfa6cd67bcb1acff3")

TWEB_TEST_MODULUS = (
    "c8c11d635691fac091dd9489aedced2932aa8a0bcefef05fa800892d9b52ed03"
    "200865c9e97211cb2ee6c7ae96d3fb0e15aeffd66019b44a08a240cfdd2868a8"
    "5e1f54d6fa5deaa041f6941ddf302690d61dc476385c2fa655142353cb4e4b59"
    "f6e5b6584db76fe8b1370263246c010c93d011014113ebdf987d093f9d37c2be"
    "48352d69a1683f8f6e6c2167983c761e3ab169fde5daaa12123fa1beab621e4d"
    "a5935e9c198f82f35eae583a99386d8110ea6bd1abb0f568759f62694419ea5f"
    "69847c43462abef858b4cb5edc84e7b9226cd7bd7e183aa974a712c079dde85b"
    "9dc063b8a5c08e8f859c0ee5dcd824c7807f20153361a7f63cfd2a433a1be7f5")

# A 1024-bit key.
SHORT_KEY = """-----BEGIN RSA PUBLIC KEY-----
MIGJAoGBAMBvrxwgy0g1WuxFbnjB79af4juEIO3ZXfx30SS/tndZtRAb4XJuUkTj
uONmIsoK45uRKr4M3ALh8hMjCUXWfEOJAcd/CQjW5Iki3JK6DDkh9vZnPdM0vYv9
mYMNNrfzbwRjZeV714GXl0lT5km9M59gELCLwoFVOeKaLC400rX9AgMBAAE=
-----END RSA PUBLIC KEY-----"""

DEV_KEY = (ROOT / "config/dev/server_public.pem").read_text()

# The commit of this repository a build is made from (ci/configure.sh).
BUILD_ID = "4f1c0d3b9a8e7f6a5b4c3d2e1f0a9b8c7d6e5f40"

# The server's edges as the repository variable names them, and as the patch
# takes them.
EDGES = "wss://a1b2.gcorecdn.com/apiws, wss://ru.pluma.chat/apiws"
EDGE_URLS = ["wss://a1b2.gcorecdn.com/apiws", "wss://ru.pluma.chat/apiws"]


def fingerprint(pem):
    return patch.key_fingerprint(*patch.parse_pkcs1_public_key(pem))


class KeyTest(unittest.TestCase):
    def test_telegram_fingerprints(self):
        self.assertEqual(fingerprint(TELEGRAM_PROD), 0xD09D1D85DE64FD85)
        self.assertEqual(fingerprint(TELEGRAM_TEST), 0xB25898DF208D2603)

    def test_hex_as_tweb_carries_it(self):
        # The conversion reproduces tweb's own hex of Telegram's keys, which
        # tweb fingerprints the same way the server does.
        for pem, modulus in ((TELEGRAM_PROD, TWEB_PROD_MODULUS), (TELEGRAM_TEST, TWEB_TEST_MODULUS)):
            n, e = patch.parse_pkcs1_public_key(pem)
            self.assertEqual(n.hex(), modulus)
            self.assertEqual(e.hex(), "010001")

    def test_dev_key_fingerprint(self):
        # The fingerprint the server prints for the development key
        # (tools/genserverkey in the server repository).
        self.assertEqual(fingerprint(DEV_KEY), 14037083214707814241)

    def test_rejects_other_formats(self):
        for pem in (TELEGRAM_PROD.replace("RSA PUBLIC KEY", "PUBLIC KEY"),
                    TELEGRAM_PROD.replace("MIIBCg", "MIIB*g"),
                    "\n".join(TELEGRAM_PROD.splitlines()[:3] + TELEGRAM_PROD.splitlines()[-1:])):
            with self.subTest(pem=pem[:60]), self.assertRaises(patch.PatchError):
                patch.parse_pkcs1_public_key(pem)


class ServerUrlTest(unittest.TestCase):
    def test_valid(self):
        for url, want in (
            ("wss://pluma.chat/apiws", "wss://pluma.chat/apiws"),
            ("wss://Web.Pluma.Chat:8443/apiws", "wss://web.pluma.chat:8443/apiws"),
            ("wss://203.0.113.7/apiws", "wss://203.0.113.7/apiws"),
            ("wss://[2001:db8::1]/apiws", "wss://[2001:db8::1]/apiws"),
            ("ws://localhost:11443/apiws", "ws://localhost:11443/apiws"),
            ("ws://127.0.0.1:11443/apiws", "ws://127.0.0.1:11443/apiws"),
            ("ws://[::1]:11443/apiws", "ws://[::1]:11443/apiws"),
        ):
            with self.subTest(url=url):
                self.assertEqual(patch.parse_server_url(url), want)

    def test_rejects(self):
        for url in (
            "https://pluma.chat/apiws",
            "ws://pluma.chat/apiws",
            "ws://192.168.1.10:11443/apiws",
            "WSS://pluma.chat/apiws",
            "wss://pluma.chat",
            "wss://pluma.chat/apiws?key=1",
            "wss://pluma.chat/apiws#x",
            "wss://user@pluma.chat/apiws",
            "wss://pluma.chat/api'ws",
            "wss://pluma.chat:0/apiws",
            "wss://pluma.chat:65536/apiws",
            "wss://-pluma.chat/apiws",
            "wss://pluma..chat/apiws",
            "wss://300.0.113.7/apiws",
            "wss://[2001:db8::zz]/apiws",
            " wss://pluma.chat/apiws",
        ):
            with self.subTest(url=url), self.assertRaises(patch.PatchError):
                patch.parse_server_url(url)


class EdgeUrlsTest(unittest.TestCase):
    def test_valid(self):
        server = "wss://web.pluma.chat/apiws"
        for value, want in (
            ("", []),
            ("  ", []),
            ("wss://a1b2.gcorecdn.com/apiws", ["wss://a1b2.gcorecdn.com/apiws"]),
            ("wss://a1b2.gcorecdn.com/apiws, wss://RU.Pluma.Chat/apiws",
             ["wss://a1b2.gcorecdn.com/apiws", "wss://ru.pluma.chat/apiws"]),
            ("wss://ru.pluma.chat/apiws,wss://a1b2.gcorecdn.com/apiws",
             ["wss://ru.pluma.chat/apiws", "wss://a1b2.gcorecdn.com/apiws"]),
            (",".join(f"wss://e{i}.example.net/apiws" for i in range(4)),
             [f"wss://e{i}.example.net/apiws" for i in range(4)]),
        ):
            with self.subTest(value=value):
                self.assertEqual(patch.parse_edge_ws_urls(value, server), want)
        # The server on another port: the same name on 443 is a host of its own.
        self.assertEqual(patch.parse_edge_ws_urls("wss://web.pluma.chat/apiws", "wss://web.pluma.chat:8443/apiws"),
                         ["wss://web.pluma.chat/apiws"])
        self.assertEqual(patch.edge_host("wss://ru.pluma.chat/apiws"), "ru.pluma.chat")

    def test_rejects(self):
        server = "wss://web.pluma.chat/apiws"
        for value in (
            "ws://ru.pluma.chat/apiws",
            "https://ru.pluma.chat/apiws",
            "wss://ru.pluma.chat",
            "wss://ru.pluma.chat/",
            "wss://ru.pluma.chat/ws",
            "wss://ru.pluma.chat:443/apiws",
            "wss://ru.pluma.chat:8443/apiws",
            "wss://ru.pluma.chat/apiws?x=1",
            "wss://user@ru.pluma.chat/apiws",
            "wss://194.87.226.185/apiws",
            "wss://[2001:db8::1]/apiws",
            "wss://localhost/apiws",
            "wss://-ru.pluma.chat/apiws",
            "wss://ru..pluma.chat/apiws",
            "wss://kws1.web.telegram.org/apiws",
            "wss://telegram.org/apiws",
            "wss://pluma.t.me/apiws",
            "wss://web.pluma.chat/apiws",
            "wss://ru.pluma.chat/apiws,wss://ru.pluma.chat/apiws",
            "wss://ru.pluma.chat/apiws,wss://RU.pluma.chat/apiws",
            "wss://ru.pluma.chat/apiws,",
            ",wss://ru.pluma.chat/apiws",
            "wss://ru.pluma.chat/apiws;wss://a1b2.gcorecdn.com/apiws",
            ",".join(f"wss://e{i}.example.net/apiws" for i in range(5)),
        ):
            with self.subTest(value=value), self.assertRaises(patch.PatchError):
                patch.parse_edge_ws_urls(value, server)


class NodeEnginesTest(unittest.TestCase):
    def test_upstream_range(self):
        spec = "^22.18.0 || >=24.11.0"
        for version, ok in (("24.22.1", True), ("22.18.0", True), ("22.30.0", True), ("26.0.0", True),
                            ("22.17.9", False), ("23.5.0", False), ("24.10.9", False), ("20.19.0", False)):
            with self.subTest(version=version):
                self.assertEqual(patch.node_satisfies(version, spec), ok)

    def test_other_forms(self):
        self.assertTrue(patch.node_satisfies("22.13.0", ">=22.13"))
        self.assertTrue(patch.node_satisfies("24.11.5", "~24.11.0"))
        self.assertFalse(patch.node_satisfies("24.12.0", "~24.11.0"))
        self.assertTrue(patch.node_satisfies("24.22.1", ">=24 <25"))
        self.assertFalse(patch.node_satisfies("25.0.0", ">=24 <25"))

    def test_rejects_unknown_syntax(self):
        for spec in ("24.x", "lts/*", "", ">=24 ||"):
            with self.subTest(spec=spec), self.assertRaises(patch.PatchError):
                patch.node_satisfies("24.22.1", spec)


def config(**over):
    upstream = patch.load_env(ROOT / "upstream.env")
    app = patch.load_env(ROOT / "config/app.env")
    args = dict(server_url="wss://pluma.chat/apiws", rsa_pem=DEV_KEY, target="server", build_id=BUILD_ID, edge_ws_urls="")
    args.update(over.pop("args", {}))
    upstream.update(over.pop("upstream", {}))
    app.update(over.pop("app", {}))
    return patch.Config(upstream, app, **args)


class ConfigTest(unittest.TestCase):
    def test_repository_config(self):
        c = config()
        self.assertEqual((c.app_name, c.api_id, c.layer), ("Pluma", 10004, 233))
        self.assertRegex(c.api_hash, r"\A[0-9a-f]{32}\Z")
        self.assertEqual(c.fingerprint, 14037083214707814241)
        self.assertEqual(len(c.modulus), 512)
        self.assertEqual((c.build_id, c.required_epoch), (BUILD_ID, 0))
        self.assertEqual(config(app={"PLUMA_REQUIRED_EPOCH": "3"}).required_epoch, 3)
        self.assertEqual(config(args={"build_id": "a" * 64}).build_id, "a" * 64)
        dev = patch.load_env(ROOT / "config/dev/server.env")
        self.assertEqual(patch.parse_server_url(dev["PLUMA_SERVER_URL"]), "ws://localhost:11443/apiws")
        self.assertEqual(dev["PLUMA_EDGE_WS_URLS"], "")
        self.assertEqual(c.edge_ws_urls, [])
        self.assertEqual(c.record()["edge_ws_urls"], [])
        edged = config(args={"edge_ws_urls": EDGES})
        self.assertEqual(edged.edge_ws_urls, EDGE_URLS)
        self.assertEqual(edged.record()["edge_ws_urls"], EDGE_URLS)

    def test_rejects(self):
        for over in (
            {"args": {"server_url": "ws://pluma.chat/apiws"}},
            {"args": {"rsa_pem": SHORT_KEY}},
            {"args": {"target": "release"}},
            {"app": {"PLUMA_API_HASH": "036E9BCFB4175B817EAE73952C7DA3C5"}},
            {"app": {"PLUMA_API_HASH": ""}},
            {"app": {"PLUMA_API_ID": "web"}},
            {"app": {"PLUMA_API_ID": "0"}},
            {"app": {"PLUMA_APP_NAME": "Pluma'"}},
            {"app": {"PLUMA_APP_NAME": "<Pluma>"}},
            {"upstream": {"UPSTREAM_LAYER": ""}},
            {"upstream": {"NODE_VERSION": "lts"}},
            {"args": {"build_id": ""}},
            {"args": {"build_id": BUILD_ID[:12]}},
            {"args": {"build_id": BUILD_ID.upper()}},
            {"args": {"build_id": BUILD_ID + "\n"}},
            {"args": {"edge_ws_urls": "wss://pluma.chat/apiws"}},
            {"args": {"edge_ws_urls": "ws://ru.pluma.chat/apiws"}},
            {"app": {"PLUMA_REQUIRED_EPOCH": ""}},
            {"app": {"PLUMA_REQUIRED_EPOCH": "-1"}},
            {"app": {"PLUMA_REQUIRED_EPOCH": "01"}},
            {"app": {"PLUMA_REQUIRED_EPOCH": "1.5"}},
            {"app": {"PLUMA_REQUIRED_EPOCH": "1" * 10}},
        ):
            with self.subTest(over=over), self.assertRaises(patch.PatchError):
                config(**over)


class TraceTest(unittest.TestCase):
    def test_finds(self):
        for text, kind in (
            ("{id: 2, host: '149.154.167.50',  port: 80}", "address"),
            ("connect('91.108.56.130:443')", "address"),
            ("[2001:b28:f23d:f001::a]:443", "address"),
            ("2001:67C:4E8:F002::A", "address"),
            ("`wss://${s}ws${dcId}.web.telegram.org/apiws`", "endpoint"),
            ("'https://' + subdomain + '.Web.Telegram.org/'", "endpoint"),
            ("'//t.me/_websync_?authed=1'", "endpoint"),
            ("modulus: '" + TWEB_TEST_MODULUS.upper() + "'", "server key"),
            (TELEGRAM_PROD, "server key"),
            ("fingerprint 0xD09D1D85DE64FD85", "server key"),
            ('"gcm_sender_id": "122867383838"', "credential"),
        ):
            with self.subTest(text=text[:50]):
                self.assertIn(kind, [k for k, _ in patch.telegram_traces(text)])

    def test_ignores(self):
        for text in (
            "https://web.telegram.org/a/",
            "https://t.me/durov",
            "149.154.176.1 192.0.2.1 91.108.20.1",
            "version 1.149.154.167.50 and 149.154.167.50.1",
            "ws://localhost:11443/apiws",
            TWEB_PROD_MODULUS[:31],
        ):
            with self.subTest(text=text):
                self.assertEqual(patch.telegram_traces(text), [])


class IdentityColorsTest(unittest.TestCase):
    def test_table(self):
        hex_color = r"\A#[0-9A-Fa-f]{6}\Z"
        for identity, table in patch.IDENTITY_COLORS.items():
            with self.subTest(identity=identity):
                self.assertIn(identity, patch.IDENTITIES)
                self.assertEqual(tuple(k for k, _, _ in table), patch._IDENTITY_KEYS)
                for key, old, new in table:
                    self.assertRegex(new, hex_color)
                    # Web K has one name colour for every theme, no dark one.
                    if key == "dark name":
                        self.assertIsNone(old)
                    else:
                        self.assertRegex(old, hex_color)
        for _, identity in patch.IDENTITY_AS_PLAIN:
            self.assertIn(identity, patch.IDENTITY_COLORS)


class PremiumGradientTest(unittest.TestCase):
    def test_from_the_palette(self):
        # Pluma's Premium gradient takes the palette's colours, not new ones.
        palette = {new.upper() for table in patch.THEME_COLORS.values() for _, _, new in table}
        palette |= {c.upper() for table in patch.IDENTITY_COLORS.values() for _, _, c in table if c}
        palette |= {"#" + c.upper() for colors in patch.CALL_BACKGROUNDS.values() for c in colors}
        palette |= {"#" + c.upper() for _, new in patch.THEME_SETTINGS for c in re.findall(r"0x([0-9A-Fa-f]{6})", new)}
        for color in patch.PREMIUM_GRADIENT:
            with self.subTest(color=color):
                self.assertIn(color, palette)

    def test_star_gradient(self):
        # The star brand/render.sh draws is in the same gradient as the page's.
        svg = (patch.BRAND / "src/premium-gradient.svg").read_text()
        self.assertEqual(tuple(re.findall(r'stop-color="(#[0-9A-F]{6})"', svg)), patch.PREMIUM_GRADIENT)
        self.assertEqual(re.findall(r'offset="([\d.]+)"', svg), ["0.1222", "0.5025", "0.9883"])
        self.assertIn("52.62deg, {} 12.22%, {} 50.25%, {} 98.83%".format(*patch.PREMIUM_GRADIENT),
                      patch.PREMIUM_EDITS[0][2])

    def test_shades(self):
        for n in (2, 7, 10, 17):
            with self.subTest(n=n):
                shades = patch.premium_shades(n)
                self.assertEqual(len(shades), n)
                self.assertEqual((shades[0], shades[-1]), (patch.PREMIUM_GRADIENT[0], patch.PREMIUM_GRADIENT[-1]))
                # From light to dark, every step the same up to rounding.
                light = [sum(int(c[i:i + 2], 16) for i in (1, 3, 5)) for c in shades]
                steps = [a - b for a, b in zip(light, light[1:])]
                self.assertTrue(all(d > 0 for d in steps), shades)
                self.assertLessEqual(max(steps) - min(steps), 3, shades)
        self.assertIn(patch.PREMIUM_GRADIENT[1], patch.premium_shades(5))


class TreeTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.dir.name)
        (root / "src/lib/mtproto").mkdir(parents=True)
        (root / "src/lib/mtproto/dcConfigurator.ts").write_text("")
        (root / "a.txt").write_text("one two two\nvoid f() {\n    body;\n}\n")
        self.tree = patch.Tree(root)

    def tearDown(self):
        self.dir.cleanup()

    def test_replace_counts(self):
        with self.assertRaises(patch.PatchError):
            self.tree.replace("a.txt", "two", "2")
        with self.assertRaises(patch.PatchError):
            self.tree.replace("a.txt", "three", "3")
        self.tree.replace("a.txt", "two", "2", count=2)
        self.assertTrue(self.tree.read("a.txt").startswith("one 2 2\n"))

    def test_replace_body(self):
        with self.assertRaises(patch.PatchError):
            self.tree.replace_body("a.txt", "void f() {\n", "\n}\n", "    other;", must_contain=("missing",))
        self.tree.replace_body("a.txt", "void f() {\n", "\n}\n", "    other;", must_contain=("body;",))
        self.assertTrue(self.tree.read("a.txt").endswith("void f() {\n    other;\n}\n"))

    def test_replace_block(self):
        with self.assertRaises(patch.PatchError):
            self.tree.replace_block("a.txt", "void g() {", "\n}\n", "")
        self.tree.replace_block("a.txt", "void f() {", "\n}\n", "int x;\n", must_contain=("body;",))
        self.assertEqual(self.tree.read("a.txt"), "one two two\nint x;\n")

    def test_replace_within(self):
        # The region ends at the first tail: "two" twice before it, once in it.
        self.tree.write("a.txt", "two {\n two two\n}\ntwo\n")
        with self.assertRaises(patch.PatchError):
            self.tree.replace_within("a.txt", "two {\n", "\n}", (("two", "2", 3),))
        with self.assertRaises(patch.PatchError):
            self.tree.replace_within("a.txt", "three {\n", "\n}", (("two", "2", 2),))
        self.tree.replace_within("a.txt", "two {\n", "\n}", (("two", "2", 2),))
        self.assertEqual(self.tree.read("a.txt"), "two {\n 2 2\n}\ntwo\n")

    def test_expect(self):
        self.tree.expect("a.txt", "body;")
        self.tree.expect("a.txt", "two", count=2)
        with self.assertRaises(patch.PatchError):
            self.tree.expect("a.txt", "two")

    def test_replace_file(self):
        sha256 = hashlib.sha256(self.tree.read("a.txt").encode()).hexdigest()
        with self.assertRaises(patch.PatchError):
            self.tree.replace_file("a.txt", "0" * 64, b"new")
        with self.assertRaises(patch.PatchError):
            self.tree.replace_file("b.txt", sha256, b"new")
        self.tree.replace_file("a.txt", sha256, b"new")
        self.assertEqual(self.tree.read("a.txt"), "new")
        self.tree.replace_file("a.txt", hashlib.sha256(b"new").hexdigest(), None)
        self.assertFalse((self.tree.root / "a.txt").exists())

    def test_not_a_checkout(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(patch.PatchError):
            patch.Tree(d)


# --- the patch on the pinned upstream ------------------------------------------

# What the patch reads, from the commit upstream.env pins.
UPSTREAM_PATHS = ("src", "public/version", "public/site.webmanifest", "public/site_apple.webmanifest",
                  "public/browserconfig.xml", "public/assets/img", "public/changelogs", "package.json", "index.html", "vite.config.ts",
                  "keepAsset.js", "tsconfig.json")

THEME = "src/helpers/themeController.ts"
STATE = "src/config/state.ts"
SIDEBAR = "src/components/sidebarLeft/index.ts"
BASE = "src/scss/base.scss"
CHATLIST = "src/scss/partials/_chatlist.scss"
BIRTHDAYS = "src/components/sidebarLeft/birthdaySuggestions.tsx"
PROFILE = "src/components/peerProfile.tsx"
PEER_COLORS = "src/lib/appManagers/utils/peers/getPeerColorById.ts"
DIALOG_COLORS = "src/lib/appManagers/utils/peers/dialogColors.ts"
ARCHIVE = "src/components/archiveDialog.module.scss"
FEATURE_ICON = "src/components/featureDetailsIconSticker.module.scss"
SAVED_TAGS = "src/lib/appManagers/utils/reactions/savedTagsAvailable.ts"
CONTEXT_MENU = "src/components/chat/contextMenu.ts"
BUBBLES = "src/components/chat/bubbles.ts"
TOPBAR_SEARCH = "src/components/chat/topbarSearch.tsx"
REACTIONS_MENU = "src/components/chat/reactionsMenu.ts"
MATCH_HOST = "src/lib/richTextProcessor/matchTelegramUrlHost.ts"

DC = "src/lib/mtproto/dcConfigurator.ts"
RSA = "src/lib/mtproto/rsaKeysManager.ts"
APP = "src/config/app.ts"



def damaged(text):
    """text with its first word misspelt: a place upstream changed."""
    i = re.search(r"[A-Za-z]", text).start() + 1
    return text[:i] + "_" + text[i:]


# Damage to each place the patch edits or checks, as (file, text in the
# pinned upstream, replacement): every one must stop the patch with an error
# that names the file.
DAMAGE = (
    # Premium stickers: each gate and the import its edit is anchored on.
    *((rel, old, old.replace("(", "( ", 1) if "(" in old else old.replace("= ", "=  ", 1))
      for rel, old, _ in patch.PREMIUM_STICKER_GATES),
    ("src/components/chat/input.ts", patch.EFFECT_THUMB_IMPORT, patch.EFFECT_THUMB_IMPORT.replace("import ", "import type ", 1)),
    ("src/lib/mtproto/schema.ts", '"layer":233', '"layer":234'),
    ("public/version", "2.3 (686)", "2.3 (700)"),
    ("package.json", '"pnpm@11.16.0"', '"pnpm@11.17.0"'),
    ("package.json", '"^22.18.0 || >=24.11.0"', '">=26.0.0"'),
    (DC, "export function constructTelegramWebSocketUrl(_dcId", "export function constructTelegramWebSocketUrl(dcId"),
    (DC, "${suffix}.web.telegram.org/${path}", "${suffix}.web.telegram.org/${route}"),
    (DC, "interpolated unchecked", "interpolated as is"),
    (DC, "host: '149.154.175.50'", "host: '149.154.175.51'"),
    (DC, "private transportHTTP = (", "private transportHttp = ("),
    (DC, "return new HTTP(dcId, chosenServer, logSuffix);", "return new Http(dcId, chosenServer, logSuffix);"),
    ("src/lib/appManagers/apiManager.ts", "import.meta.env.VITE_MTPROTO_HTTP_UPLOAD", "import.meta.env.VITE_MTPROTO_HTTP_UPLOADS"),
    (RSA, "export class RSAKeysManager {", "export class RsaKeysManager {"),
    (RSA, "e8bb3305c0b52c6cf2afdf7637313489", "e8bb3305c0b52c6cf2afdf7637313488"),
    (RSA, "this.publisKeysHex = this.testPublicKeysHex;", "this.publisKeysHex = this.testKeysHex;"),
    (RSA, "import Modes from '@config/modes';", "import Modes from '@/config/modes';"),
    (APP, "'webk.telegram.org']", "'webk.telegram.org', 'webz.telegram.org']"),
    (APP, "id: +import.meta.env.VITE_API_ID,", "id: Number(import.meta.env.VITE_API_ID),"),
    (APP, "hash: import.meta.env.VITE_API_HASH,", "hash: String(import.meta.env.VITE_API_HASH),"),
    (APP, "pushServerKey: import.meta.env.VITE_PUSH_SERVER_KEY,", "pushServerKey: import.meta.env.VITE_PUSH_KEY,"),
    (APP, "baseDcId: BASE_DC_ID as TrueDcId,", "baseDcId: 4 as TrueDcId,"),
    (patch.BASE_DC, "export const BASE_DC_ID = 2;", "export const BASE_DC_ID = 4;"),
    (APP, "App.id = 2496;", "App.id = 2496; App.suffix = 'W';"),
    ("src/pages/cards/SignInCard.tsx", "new Set([1, 2, 3, 4, 5])", "new Set([1, 2, 3, 4, 5, 6])"),
    ("src/lib/telegramMeWebManager.ts", "public setAuthorized(canRedirect: boolean) {", "public setAuthorized(canRedirect: boolean, force?: boolean) {"),
    ("src/lib/telegramMeWebManager.ts", "_websync_?authed=", "_sync_?authed="),
    ("src/lib/webPushApiManager.ts", "public subscribe = (): Promise", "public subscribe = async(): Promise"),
    ("vite.config.ts", "title: 'Telegram Web',", "title: 'Telegram Web K',"),
    ("index.html", '<link rel="canonical" href="{{origin}}">', '<link rel="canonical" href="{{url}}">'),
    ("public/site.webmanifest", '"name": "Telegram Web"', '"name": "Telegram"'),
    ("public/site_apple.webmanifest", '"origin": "https://telegram.me"', '"origin": "https://telegram.dog"'),
    ("public/site.webmanifest", '"gcm_sender_id"', '"gcm_sender"'),
    # Traces of Telegram anywhere else in the client's sources, and a
    # second server.
    ("src/lib/mtproto/networker.ts", " * Originally from:\n", " * Originally from:\n * 149.154.167.51:443\n"),
    ("src/lib/mtproto/networker.ts", " * Originally from:\n", " * Originally from:\n * wss://zws2.web.telegram.org/apiws\n"),
    ("src/lib/mtproto/networker.ts", " * Originally from:\n", " * Originally from:\n * " + TWEB_TEST_MODULUS + "\n"),
    (DC, "export class DcConfigurator {", "const fallback = 'wss://pluma.example/apiws';\nexport class DcConfigurator {"),
    # The brand: icons, logos and tiles.
    ("public/site.webmanifest", '"src": "assets/img/screenshot.jpg"', '"src": "assets/img/screenshot2.jpg"'),
    ("index.html", '<path id="logo" fill-rule="evenodd" d="M80,0 C124', '<path id="logo" d="M80,0 C124'),
    ("index.html", "M114.262551,46.4516129", "M114.26,46.45"),
    ("src/pages/cards/SignInCard.tsx", '<use href="#logo"/>', '<use href="#logo-round"/>'),
    ("src/helpers/qrCode/paintQrCode.ts", "text.replace(/(fill:).+?(;)/,", "text.replace(/(fill:).+?(;)/g,"),
    ("index.html", 'content="#2d89ef"', 'content="#2b5797"'),
    ("public/browserconfig.xml", "<TileColor>#2d89ef</TileColor>", "<TileColor>#2b5797</TileColor>"),
    ("src/lib/uiNotificationsManager.ts", "ctx.fillStyle = '#3390ec';", "ctx.fillStyle = '#3390EC';"),
    # The name: a string that says Telegram anew, one that no longer does,
    # and the places in the code.
    ("src/lang.ts", "  'AppName': 'Telegram',\n", "  'AppName': 'Telegram',\n  'AppNameFull': 'Telegram Messenger',\n"),
    ("src/langSign.ts", "'Sign in to Telegram'", "'Sign in'"),
    ("src/lang.ts", "'TelegramFeaturesUrl': 'https://t.me/TelegramTips'", "'TelegramFeaturesUrl': 'https://t.me/Tips'"),
    (SIDEBAR, "btnMenuFooter.href = 'https://github.com/morethanwords/tweb", "btnMenuFooter.href = 'https://github.com/tweb"),
    (APP, "`Telegram Web${App.suffix} ${App.version}", "`Telegram Web ${App.suffix} ${App.version}"),
    (SIDEBAR, "  t.textContent = getAppVersionText();\n", "  t.textContent = 'Telegram Web';\n"),
    (SIDEBAR, "a.href = 'https://bugs.telegram.org/?tag_ids=40&sort=time';", "a.href = 'https://bugs.telegram.org/';"),
    ("src/lib/appManagers/apiUpdatesManager.ts", "**Telegram Web${App.suffix} ${langStr}", "**Telegram Web ${langStr}"),
    ("src/lib/appManagers/appMessagesManager.ts", "first_name: 'Telegram',\n        phone: '42777'",
     "first_name: 'Telegram Notifications',\n        phone: '42777'"),
    ("src/lib/serviceWorker/push.ts", "showNotification('Telegram Web', {", "showNotification('Telegram Web K', {"),
    ("src/lib/serviceWorker/push.ts", "    title = 'Telegram';\n", "    title = 'Telegram Web';\n"),
    # The link scheme, and a tg:// link the patch does not know.
    ("src/pages/cards/SignQRCard.tsx", "'tg://login?token='", "'tg://login/?token='"),
    ("src/components/instantView.tsx", "wrapUrl('tg://iv?url='", "wrapUrl('tg://iv/?url='"),
    ("src/lib/settingsSearch/link.ts", "const PREFIX = 'tg://settings';", "const PREFIX = 'tg://settings/';"),
    ("src/lib/richTextProcessor/wrapUrl.ts", "url.match(/^tg:(?:\\/\\/)?(.+?)", "url.match(/^tg:(?:\\/\\/)(.+?)"),
    ("src/lib/richTextProcessor/wrapUrl.ts", "export default function wrapUrl(",
     "export const RESOLVE = 'tg://resolve';\nexport default function wrapUrl("),
    ("src/lib/richTextProcessor/wrapUrl.ts", "export default function wrapUrl(",
     "export const RESOLVE = /tg:\\/\\/resolve/;\nexport default function wrapUrl("),
    ("src/lib/richTextProcessor/inferRichMessageNoAutolink.ts", "|tg:\\/\\/|", "|(?:tg):\\/\\/|"),
    # The colours.
    (THEME, "    'primary-color': '#3390ec',\n", "    'primary-color': '#3390EC',\n"),
    (THEME, "import {changeColorAccent, ColorRgb, ensureTextContrast,", "import {changeColorAccent, ensureTextContrast, ColorRgb,"),
    (THEME, "      hex: newAccentHex,\n      darkenAlpha: 0.04\n", "      hex: newAccentHex,\n      darkenAlpha: 0.05\n"),
    (THEME, "    if(!isNight/*  || true */) {\n", "    if(!isNight) {\n"),
    (THEME, "hex: isNight ? '#ffffff' : outgoingGradient ?", "hex: isNight ? '#fff' : outgoingGradient ?"),
    (STATE, "    accent_color: 0x3390ec,\n", "    accent_color: 0x3390EC,\n"),
    (STATE, "        fourth_background_color: 0x4f5bd5\n", "        fourth_background_color: 0x4f5bd6\n"),
    (STATE, "  baseThemeNight: 'hsla(299.142857,", "  baseThemeNight: 'hsla(299.14,"),
    ("src/lib/appManagers/utils/state/loadState.ts", "STATE_INIT, AppTheme} from '@config/state';",
     "STATE_INIT, type AppTheme} from '@config/state';"),
    ("src/lib/appManagers/utils/state/loadState.ts", "        theme.settings = [theme.settings as any];\n",
     "        theme.settings = [theme.settings];\n"),
    ("src/helpers/rowIconBackground.ts", "  blue: '#2196F3',", "  blue: '#2196f3',"),
    (BASE, '@include avatar-color("blue", #5CAFFA, #408ACF);', '@include avatar-color("blue", #5CAFFA, #408ACE);'),
    # People's identity colours: the avatars, the names, the code that
    # applies them, the plain uses of the blue gradient, and Telegram's blue
    # or cyan in a place the patch does not know.
    (BASE, '@include avatar-color("cyan", #53edd6, #28c9b7);', '@include avatar-color("cyan", #53EDD6, #28C9B7);'),
    (PEER_COLORS, "['#309EBA'], ['#368AD1']", "['#309EBA'], ['#3E88F7']"),
    (PEER_COLORS, "['#C7508B']];", "['#C7508B'], ['#A0A0A0']];"),
    (DIALOG_COLORS, "'cyan', 'blue', 'pink'] as const;", "'blue', 'cyan', 'pink'] as const;"),
    (PEER_COLORS, "const _DialogColorsFg = DialogColorsFg;", "const _DialogColorsFg = [...DialogColorsFg];"),
    (PEER_COLORS, "replaceColors(_DialogColorsFg.slice(), peerColorOptions);",
     "replaceColors(_DialogColorsFg.slice(), peerColorOptions || []);"),
    (ARCHIVE, "background: linear-gradient(#5CAFFA, #408ACF);", "background: linear-gradient(#5CAFFA 10%, #408ACF);"),
    (FEATURE_ICON, "background: linear-gradient(#5CAFFA, #408ACF);", "background: linear-gradient(#5CAFFA, #408ACF 90%);"),
    ("src/scss/partials/_avatar.scss", '  &[data-color="archive"] {\n',
     '  &[data-color="saved"] {\n    --color-top: #5cafFA;\n  }\n\n  &[data-color="archive"] {\n'),
    ("src/config/themePresets.ts", "name === 'blue') return 0x3e88f7;", "name === 'blue') return 0x368ad1;"),
    ("src/config/themePresets.ts", "name === 'blue') return 0x3e88f7;", "name === 'blue') return 0x28C9B7;"),
    (BASE, "--avatar-color-story-unread-to: #3da1fd;", "--avatar-color-story-unread-to: #3DA1FD;"),
    (BASE, "--message-checkbox-color: #61c642;", "--message-checkbox-color: #61C642;"),
    (BASE, "--message-out-time-color: rgba(255, 255, 255, .6);", "--message-out-time-color: rgba(255, 255, 255, .5);"),
    ("src/components/wallet/wallet.module.scss", "linear-gradient(#70a7db, #408acf)", "linear-gradient(#70a7db, #408acf 90%)"),
    (BASE, "  --badge-text-color: #fff;\n  --original-ripple-color", "  --badge-text-color: white;\n  --original-ripple-color"),
    ("src/scss/partials/_button.scss", ".btn-color-primary {\n  background: var(--primary-color);\n  color: #fff;",
     ".btn-color-primary {\n  background: var(--primary-color);\n  color: white;"),
    ("src/scss/partials/_chat.scss", "    color: #fff !important;\n    background-color: var(--primary-color) !important;\n\t\tz-index: 3;",
     "    background-color: var(--primary-color) !important;\n    color: #fff !important;\n\t\tz-index: 3;"),
    ("src/components/popups/starGiftValue.module.scss", "  background: var(--primary-button-color);\n  color: #fff;",
     "  background: var(--primary-button-color);\n  color: white;"),
    ("src/components/wallet/tonConnect/tonConnect.module.scss", "  background-color: var(--primary-color);\n  color: #fff;",
     "  background-color: var(--primary-color);\n  color: white;"),
    ("src/scss/partials/_checkbox.scss", "        stroke: #fff;\n", "        stroke: white;\n"),
    ("src/components/popups/webAppLocationAccess.module.scss", "color: var(--white);", "color: #fff;"),
    (FEATURE_ICON, "  &:global(.background-gradient-stories) {\n",
     "  &:global(.background-gradient-premium) {\n    background: var(--premium-gradient);\n  }\n\n"
     "  &:global(.background-gradient-stories) {\n"),
    (FEATURE_ICON, "&:global(.background-gradient-avatar)", "&:global(.background-gradient-peer)"),
    ("src/scss/partials/_badge.scss", "  &-primary {\n    background-color: var(--primary-color);\n",
     "  &-primary {\n    background: var(--primary-color);\n"),
    ("src/scss/partials/_slider.scss", "        .badge {\n          background-color: var(--primary-color);\n",
     "        .badge {\n          background: var(--primary-color);\n"),
    (CHATLIST, "    background-color: var(--chatlist-status-color);\n  }\n",
     "    background: var(--chatlist-status-color);\n  }\n"),
    (CHATLIST, "          color: rgba(255, 255, 255, .7);", "          color: rgba(255, 255, 255, .6);"),
    (CHATLIST, "          --color: #fff;\n", "          --color: white;\n"),
    # The birthday banner: its strings, what its new code calls, the places
    # it edits, and a way to gifts the edits do not know.
    ("src/lang.ts", "  'SendMessageTitle': 'Send message',\n", "  'SendMessageTitle': 'Send a message',\n"),
    ("src/lang.ts", "  'Suggestion.BirthdayContacts.Today': 'Birthday today',\n",
     "  'Suggestion.BirthdayContacts.Today': 'Today',\n"),
    ("src/components/popups/pickUser.tsx", "export default function showPickUserPopup(options: PopupPickUserOptions) {",
     "export default function showPickUserPopup(options: PickUserOptions) {"),
    ("src/lib/appImManager.ts", "  public async setPeer(options: Partial<ChatSetInnerPeerOptions> = {}, animate?: boolean)",
     "  public async setPeer(options: ChatSetPeerOptions = {}, animate?: boolean)"),
    # The profile's Birthday row: the places it edits.
    (PROFILE, "PeerProfile.Birthday = () => {\n  const context = useContext(PeerProfileContext);\n",
     "PeerProfile.Birthday = () => {\n  const context = usePeerProfile();\n"),
    (PROFILE, "    if(isToday()) {\n      return () => showSendGiftPopup({\n",
     "    if(isToday() && canGift()) {\n      return () => showSendGiftPopup({\n"),
    (BIRTHDAYS, "import showSendGiftPopup from '@components/popups/sendGift';",
     "import showSendGiftPopup from '@components/popups/sendGift/index';"),
    (BIRTHDAYS, "import {toastNew} from '@components/toast';", "import {toastNew, toastError} from '@components/toast';"),
    (BIRTHDAYS, "import {i18n} from '@lib/langPack';", "import {i18n, I18n} from '@lib/langPack';"),
    (BIRTHDAYS, "import {useAppState} from '@stores/appState';", "import {useAppConfig} from '@stores/appState';"),
    (BIRTHDAYS, "import {createEffect, createMemo,", "import {createEffect, createComputed, createMemo,"),
    (BIRTHDAYS, "showSendGiftPopup({peerId, birthday: birthdayPeerIds().has(peerId)});",
     "showSendGiftPopup({peerId, birthday: true});"),
    (BIRTHDAYS, "      prependPeerIds: nearbyContacts().map(({peerId}) => peerId),\n",
     "      prependPeerIds: contacts().map(({peerId}) => peerId),\n"),
    (BIRTHDAYS, "{i18n('Suggestion.BirthdayContacts.Subtitle')}", "{i18n('Suggestion.BirthdayContacts.Gift')}"),
    (BIRTHDAYS, "  const [{appConfig}] = useAppState();", "  const [{appConfig, premium}] = useAppState();"),
    (BIRTHDAYS, "() => !appConfig.premium_purchase_blocked;",
     "() => !appConfig.premium_purchase_blocked && !appConfig.stars_purchase_blocked;"),
    (BIRTHDAYS, "    canLoadBirthdayContacts() &&\n    promoDataLoaded() &&\n",
     "    promoDataLoaded() &&\n    canLoadBirthdayContacts() &&\n"),
    (BIRTHDAYS, "    if(canLoadBirthdayContacts()) void loadContactBirthdays(true);\n",
     "    if(canLoadBirthdayContacts()) void loadContactBirthdays();\n"),
    (BIRTHDAYS, "    if(canLoadBirthdayContacts()) {\n      void loadContactBirthdays();\n",
     "    if(canLoadBirthdayContacts() && !destroyed) {\n      void loadContactBirthdays();\n"),
    (BIRTHDAYS, "    if(!canLoadBirthdayContacts()) {\n", "    if(!canLoadBirthdayContacts() || !promoDataLoaded()) {\n"),
    (BIRTHDAYS, "appGiftsManager.getStarGiftOptions().catch(() => {});", "appGiftsManager.getStarGiftOptions().catch(noop);"),
    (BIRTHDAYS, "toastNew({langPackKey: 'Suggestion.BirthdayContacts.Dismissed'});",
     "toastNew({langPackKey: 'Suggestion.BirthdayContacts.Dismissed', duration: 3000});"),
    (BIRTHDAYS, "  const onDismissed = () => {\n",
     "  const onDismissed = () => {\n    showSendGiftPopup({peerId: rootScope.myId});\n"),
    # Tags of Saved Messages: each gate, the imports the patch adds to, the
    # limit of tags it leaves to the server, a gate it does not know, and the
    # function asked outside the tag gates.
    (CONTEXT_MENU, "      if(this.isTag && !rootScope.premium) {\n", "      if(this.isTag && !rootScope.isPremium) {\n"),
    (CONTEXT_MENU, "          if(!rootScope.premium && tags) {\n", "          if(tags && !rootScope.premium) {\n"),
    (CONTEXT_MENU, patch._GUARD_WITH_PROVIDER, patch._GUARD_WITH_PROVIDER.replace("import ", "import type ", 1)),
    (CONTEXT_MENU, "  private onAddTaskClick = async() => {\n",
     "  private onTagsPromo = () => hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n\n  private onAddTaskClick = async() => {\n"),
    (BUBBLES, "        if(!rootScope.premium) {\n          hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n",
     "        if(!this.chat.isPremium) {\n          hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n"),
    (BUBBLES, "      if(reactionsElement.getType() === ReactionLayoutType.Tag) {\n",
     "      if(reactionsElement.getType() === ReactionLayoutType.Tag && !rootScope.premium) {\n"
     "        hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n        return;\n      }\n\n"
     "      if(reactionsElement.getType() === ReactionLayoutType.Tag) {\n"),
    (TOPBAR_SEARCH, "import usePremium from '@stores/premium';\n", "import usePremium from '@stores/premium.ts';\n"),
    (TOPBAR_SEARCH, "  const isPremium = usePremium();\n", "  const isPremium = usePremium() as () => boolean;\n"),
    (TOPBAR_SEARCH, "    const premium = isPremium();\n", "    const premium = isPremium() || false;\n"),
    (TOPBAR_SEARCH, "      if(!isPremium()) {\n        hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n",
     "      if(isPremium() === false) {\n        hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n"),
    (REACTIONS_MENU, "        rootScope.premium ? 'Reactions.Tag.Description' : 'Reactions.Tag.PremiumHint',\n",
     "        this.premium ? 'Reactions.Tag.Description' : 'Reactions.Tag.PremiumHint',\n"),
    (REACTIONS_MENU, patch._GUARD, patch._GUARD.replace("import ", "import type ", 1)),
    ("src/lib/appManagers/apiManagerMethods.ts",
     "        reactions: ['reactions_user_max_default', 'reactions_user_max_premium'],\n",
     "        reactions: 'reactions_user_max_premium',\n"),
    ("src/lib/appManagers/appReactionsManager.ts", "      this.apiManager.getLimit('reactions'),\n",
     "      this.apiManager.getLimit('reactions', true),\n"),
    ("src/components/chat/chat.ts", "  public async sendReaction(options: SendReactionOptions) {\n",
     "  public async sendReaction(options: SendReactionOptions) {\n    savedTagsAvailable();\n"),
    # Links: the host check, the hosts it is given, the links the client
    # makes, the invite link row, and a Telegram link host the patch does
    # not know (a new one, one more of a kept kind).
    (MATCH_HOST, "  const match = matchUrlHost(url, TELEGRAM_LINK_HOSTS);\n",
     "  const match = matchUrlHost(url, TELEGRAM_LINK_HOSTS, true);\n"),
    (MATCH_HOST, "const TELEGRAM_LINK_HOSTS = ['t.me', 'telegram.me'];", "const TELEGRAM_LINK_HOSTS = ['t.me'];"),
    ("src/helpers/addAnchorListener.ts", "const match = matchTelegramUrlHost(u);", "const match = matchUrlHost(u, ['t.me']);"),
    ("src/helpers/copyContact.ts", "export const T_ME = 'https://t.me/';", "export const T_ME = 'https://t.me/' as const;"),
    ("src/components/popups/myQrCode/link.ts", "  return `https://t.me/+${phone}`;", "  return 'https://t.me/+' + phone;"),
    ("src/lib/appManagers/utils/stories/storyLink.ts", "  return `https://t.me/${username}/s/${storyId}`;",
     "  return `https://t.me/s/${username}/${storyId}`;"),
    ("src/components/sidebarLeft/tabs/businessChatLinks.tsx", "copyLink('https://t.me/' + path)", "copyLink(`https://t.me/${path}`)"),
    # The links of the new version: a tg: link of each kind the patch turns
    # into plm:, a new tg: link it does not know, and a telegram.org host.
    ("src/lib/richTextProcessor/wrapRichText.ts", "'tg://sendgrams?to='", "'tg://sendgrams/?to='"),
    ("src/helpers/string/normalizeLinkUrl.ts", "url.protocol === 'tg:'", "url.protocol == 'tg:'"),
    ("src/components/chat/inputEditor/richMessage.ts", "url.startsWith('tg://user?')", "url.startsWith('tg://user/?')"),
    ("src/lib/appManagers/utils/richMessage/validateRichMessage.ts", "'tg:', 'tonsite:'", "'tonsite:', 'tg:'"),
    ("src/lib/internalLinkProcessor.ts", "element.href.replace(/^tg:(?:", "element.href.replace(/^(?:tg):(?:"),
    ("src/helpers/copyContact.ts", "export function copyPeerId(", "const FAQ = 'https://telegram.org/faq';\nexport function copyPeerId("),
    # The help section of Settings.
    (patch.SETTINGS, "import askQuestion, {openTelegramFaq} from '@components/askQuestion';",
     "import askQuestion, {openTelegramFaq as openFaq} from '@components/askQuestion';"),
    (patch.SETTINGS, "{/* help, the way tdesktop ends its main settings */}", "{/* help */}"),
    # Telegram Business (task 105): the sale block the row leaves, and the ads switch.
    *((rel, old, old[:-2] + "~" + old[-1]) for rel, old, _ in patch.BUSINESS_EDITS),
    # Telegram's site on the screens a user reaches.
    ("src/lang.ts", "[Android](https://telegram.org/android)", "[Android](https://telegram.org/apk)"),
    ("src/components/sidebarLeft/tabs/chatAutomation.tsx", "learnMoreAnchor.href = 'https://telegram.org';",
     "learnMoreAnchor.href = 'https://telegram.org/faq';"),
    # What ci/check_bundle.py looks for in the built code.
    ("src/config/modes.ts", "const httpOnly = Modes.http = isFlagOn('http');", "const httpOnly = (Modes.http = isFlagOn('http'));"),
    ("src/config/modes.ts", " && !isFlagOn('noMultipleTransports'),", " && isFlagOn('noMultipleTransports') === false,"),
    # The message about the new version, and where the client reads it from.
    ("public/changelogs/en_2.3.md", "Web K", "Web  K"),
    ("public/changelogs/ru_2.3.md", "Web K", "Web  K"),
    ("src/lib/appManagers/apiUpdatesManager.ts", "fetch(`changelogs/${lang}_", "fetch(`news/${lang}_"),
    (patch.SETTINGS_SEARCH, "{id: 'AppSettingsTab:TelegramFaq', sectionId: 'AppSettingsTab',", "{id: 'AppSettingsTab:Faq', sectionId: 'AppSettingsTab',"),
    (patch.SETTINGS_SEARCH_OPENERS, "export const WALLET_ENTRIES = new Set([", "export const WALLET_ENTRIES =  new Set(["),
    (patch.SETTINGS_SEARCH_REGISTRY, "NON_NAVIGABLE_SECTIONS, WALLET_ENTRIES} from './openers';",
     "WALLET_ENTRIES, NON_NAVIGABLE_SECTIONS} from './openers';"),
    (patch.SETTINGS_SEARCH_REGISTRY, "(isWalletReleased() || !WALLET_ENTRIES.has(entry.id)));\n", "(isWalletReleased() || !WALLET_ENTRIES.has(entry.id)) );\n"),
    ("src/components/chat/bubbleParts/adminLogsResolver/index.tsx", "lines.push(`https://t.me/${action.new_value}`);",
     "lines.push('https://t.me/' + action.new_value);"),
    (PROFILE, "exportedInvite.link.indexOf('t.me/')", "exportedInvite.link.indexOf('/t.me/')"),
    ("src/components/popups/forward.tsx", "    copyTextToClipboard(url);\n", "    copyTextToClipboard(url || 'https://t.me/');\n"),
    ("src/helpers/getWebViewTgLink.ts", "return 'https://t.me/' + ", "return 'https://telegram.me/' && 'https://t.me/' + "),
    # The screens of the login code: the anchors of the edits, what they rely
    # on, and a link to the Telegram app or a string naming Telegram that the
    # patch does not know.
    (patch.LANG_SIGN, "'Login.Code.Resending': 'Requesting a new code...',", "'Login.Code.Resending': 'Requesting a new code…',"),
    (patch.SENT_CODE, "  return sentCode.timeout || 0;\n}\n", "  return sentCode.timeout ?? 0;\n}\n"),
    (patch.AUTH_CODE, "}, 'jolly_roger').then((animation) => {", "}, 'fragment').then((animation) => {"),
    (patch.AUTH_CODE, "key = 'PhoneNumber.Code.Fragment.Info';", "key = 'PhoneNumber.Code.Fragment';"),
    (patch.AUTH_CODE, "    const key = getResendLangKey(sentCode.next_type);\n",
     "    const key = getResendLangKey(sentCode.next_type, sentCode.type);\n"),
    (patch.AUTH_CODE, "          text=\"Login.Next\"\n", "          text=\"Login.Continue\"\n"),
    ("src/lib/lottie/lottieLoader.ts", "  | 'UtyanSearch'\n", "  | 'UtyanSearch2'\n"),
    ("src/pages/cards/SignInCard.tsx", "      const dcs = new Set([1, 2, 3, 4, 5]);\n",
     "      const dcs = new Set([1, 2, 3, 4, 5]);\n      const privacy = 'tg://settings/phone_privacy';\n"),
    (patch.LANG_SIGN, "  'Login.Code.Resending': 'Requesting a new code...',\n",
     "  'Login.Code.Resending': 'Requesting a new code...',\n  'Pluma.Code.OpenTelegram': 'Open Telegram',\n"),
    ("src/global.d.ts", "    | 'WIDGET_RESPONSE_TIMEOUT'\n", "    | 'WIDGET_RESPONSE_TIMEOUT_EXPIRED'\n"),
    (patch.AUTH_CODE, "      resending = false;\n\n      return continueLogin(code, {\n",
     "      resending = false;\n      return continueLogin(code, {\n"),
    (patch.AUTH_CODE, "      console.error('auth.resendCode error:', err);\n", "      console.error('auth.resendCode', err);\n"),
    # The verified badge: its colours and the drawing they rely on.
    *((rel, old, old.replace("fill: ", "fill:  ", 1)) for rel, old, _ in patch.VERIFIED_BADGE),
    *((rel, text, text.replace("verified-icon-", "verified-", 1)) for rel, text in patch.VERIFIED_BADGE_SHAPE[:2]),
    ("src/components/generateVerifiedIcon.ts", "  svg.append(use2, use);\n", "  svg.append(use, use2);\n"),
    ("index.html", '<path id="verified-icon-check" d="M8 8H18V18H8V8Z" />',
     '<path id="verified-icon-check" d="M7 13l4 4 8-8" />'),
    # No AI message editor: each edit.
    *((rel, old, old.replace(": ", ":  ", 1) if ": " in old else old.replace(" = ", " =  ", 1))
      for rel, old, _ in patch.NO_AI_EDITOR_EDITS),
    # The service account: its string, and the status of a support account
    # that shows it.
    ("src/lang.ts", "  'SupportStatus': 'support',\n", "  'SupportStatus': 'Support',\n"),
    (patch.USER_STATUS, "        key = 'SupportStatus';\n", "        key = 'Peer.Support';\n"),
    (patch.USER_STATUS, "        key = 'Bot';\n", "        key = user.pFlags.support ? 'SupportStatus' : 'Bot';\n"),
    ("src/lib/appImManager.ts", "    const subtitle = getUserStatusString(user);\n",
     "    const subtitle = user.pFlags.verified ? i18n('SupportStatus') : getUserStatusString(user);\n"),
    # Voice and round messages to text: their buttons, and a view-once
    # message drawn as a service line, before either is wrapped.
    (BUBBLES, patch.TRANSCRIBE_VOICE, patch.TRANSCRIBE_VOICE.replace("true", "false")),
    (BUBBLES, patch.TRANSCRIBE_ROUND, patch.TRANSCRIBE_ROUND.replace("isRound", "false")),
    (patch.CAN_SEE_MEDIA, "    // if(!document || (document as Document.document).type !== 'voice') {\n    //   return false;\n    // }\n    return false;\n",
     "    if(!document || (document as Document.document).type !== 'voice') {\n      return false;\n    }\n    return true;\n"),
    (BUBBLES, "(isSelfDestructingMediaMessage(message) && !canSeeMessageMedia(message))",
     "(isSelfDestructingMediaMessage(message) && !isVoice(message))"),
    (BUBBLES, patch.VIEW_ONCE_RETURN, "    if(returnService && !isSelfDestructingMedia) {\n"),
    (BUBBLES, patch.VIEW_ONCE_MEDIA, patch.VIEW_ONCE_MEDIA.replace("MessageMedia.messageMediaPhoto)?.ttl_seconds",
                                                                 "MessageMedia.messageMediaPhoto)?.photo && false")),
    (BUBBLES, patch.VIEW_ONCE_SERVICE_LINE, "    if(isDrawnAsService(message) && !isSelfDestructingMedia) {\n"),
    # End-to-end group calls: each edit, and what the edits rely on.
    *((rel, old, damaged(old)) for rel, old, _ in patch.E2E_GROUP_CALL_EDITS),
    *((rel, text, damaged(text)) for rel, text, _ in patch.E2E_GROUP_CALL_RELIES_ON),
    # The colours of calls.
    *((rel, old, damaged(old)) for rel, old, _ in patch.CALL_COLOR_EDITS),
    # The update prompts: the check they replace, the places of the import,
    # the build and the strings, and the screen and the button they use.
    (patch.UPDATE_SIDEBAR, patch.UPDATE_CHECK[0], damaged(patch.UPDATE_CHECK[0])),
    (patch.UPDATE_SIDEBAR, patch.UPDATE_IMPORT[0], damaged(patch.UPDATE_IMPORT[0])),
    (patch.UPDATE_APP, "  build: +import.meta.env.VITE_BUILD,\n", "  build: +import.meta.env.VITE_BUILD_NUMBER,\n"),
    ("src/lang.ts", patch.UPDATE_LANG_ANCHOR, damaged(patch.UPDATE_LANG_ANCHOR)),
    ("src/pages/deactivatedScreen.ts", "    closable: true,\n    onClose: onClick,\n", "    closable: false,\n    onClose: onClick,\n"),
    ("src/pages/deactivatedScreen.ts", "export function showDeactivatedScreen({title, subtitle, onClick}",
     "export function showDeactivatedScreen({title, subtitle, onClick, closable}"),
    (patch.UPDATE_SIDEBAR, "      appNavigationController.reload();\n    });\n\n    sidebarHeader.nextElementSibling.append(this.updateBtn);\n",
     "      appNavigationController.reload(true);\n    });\n\n    sidebarHeader.nextElementSibling.append(this.updateBtn);\n"),
    ("keepAsset.js", "    || asset.includes('version')\n", "    || asset.includes('version/')\n"),
    (patch.SERVICE_WORKER, "event.request.url.match(/\\.(js|css", "event.request.url.match(/\\.(js|html|css"),
    # The HTTPS CDN: each edit, what the edits rely on, and a page policy that
    # restricts connections.
    *((rel, old, damaged(old)) for rel, old, _ in patch.CDN_HTTPS_EDITS),
    *((rel, text, damaged(text)) for rel, text in patch.CDN_HTTPS_RELIES_ON),
    ("index.html", "base-uri 'self'\">", "base-uri 'self'; connect-src 'self'\">"),
    # The paths to the server: each edit, and what the edits rely on.
    *((rel, old, damaged(old)) for rel, old, _ in patch.PATH_EDITS),
    *((rel, text, damaged(text)) for rel, text in patch.PATH_RELIES_ON),
    # Telegram's site off the screens: each edit.
    *((rel, old, damaged(old)) for rel, old, _ in patch.TELEGRAM_SITE_EDITS),
    # What was left of Telegram's palette and English: each edit, what the
    # edits rely on, and the places of Pluma's strings.
    *((rel, old, damaged(old)) for rel, old, _ in patch.PALETTE_EDITS),
    # Pluma's Premium gradient: each edit, and each colour of the lists of features.
    *((rel, old, damaged(old)) for rel, old, _ in patch.PREMIUM_EDITS),
    *((patch.PREMIUM_FEATURES, f"{key}: '{c}'", damaged(f"{key}: '{c}'"))
      for _, key, colors in patch.PREMIUM_FEATURE_LISTS for c in colors[:1] + colors[-1:]),
    *((patch.PREMIUM_FEATURES, head, damaged(head)) for head, _, _ in patch.PREMIUM_FEATURE_LISTS),
    *((rel, old, damaged(old)) for rel, old, _ in patch.STRING_EDITS),
    *((rel, text, damaged(text)) for rel, text in patch.STRING_RELIES_ON),
    *(("src/lang.ts", anchor, damaged(anchor)) for anchor, _ in patch.PLUMA_STRINGS),
    # "@all" in groups: each edit, and what the edits rely on.
    *((rel, old, damaged(old)) for rel, old, _ in patch.MENTION_ALL_EDITS),
    *((rel, text, damaged(text)) for rel, text in patch.MENTION_ALL_RELIES_ON),
    ("src/layer.d.ts", "export namespace ChatBannedRights {", "export namespace ChatBannedRight {"),
    # The schema of the Music section: each edit, what it relies on, the types its constructors
    # join, a constructor or an id of it in upstream's schema.
    *((rel, old, damaged(old)) for rel, old, _ in patch.MUSIC_SCHEMA_EDITS),
    *((rel, text, damaged(text)) for rel, text in patch.MUSIC_SCHEMA_USES),
    # The section in the app: its manager, its doors, its player. What it adds to the state stands on
    # the edit of the schema above.
    *((rel, old, damaged(old)) for rel, old, _ in patch.MUSIC_SECTION_EDITS if rel != patch.STATE_TS),
    *((rel, text, damaged(text)) for rel, text in patch.MUSIC_SECTION_USES),
    # The section's media, listeners and downloads in the chats and the settings.
    *((rel, old, damaged(old)) for rel, old, _ in patch.MUSIC_CHAT_EDITS),
    ("src/layer.d.ts", "\nexport namespace MessageMedia {\n", "\nexport namespace MessageMedias {\n"),
    ("src/layer.d.ts", "export interface MethodDeclMap {\n", "export interface MethodsDeclMap {\n"),
    ("src/lib/mtproto/schema.ts", '"predicate":"messageMediaToDo"', '"predicate":"messageMediaPlumaTrack"'),
    ("src/lib/mtproto/schema.ts", '"API":{"constructors":[', '"API":{"constructors":[{"id":73255908,"predicate":"x","params":[],"type":"X"},'),
)


def upstream_files():
    """The files the patch reads, as {path: bytes} of the pinned commit, or
    None without a checkout of it in ./upstream (ci/fetch-upstream.sh)."""
    env = patch.load_env(ROOT / "upstream.env")
    git = ["git", "-C", str(ROOT / "upstream")]
    try:
        head = subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None
    if head != env["UPSTREAM_REF"]:
        return None
    archive = subprocess.run(git + ["archive", "--format=tar", "HEAD", *UPSTREAM_PATHS],
                             capture_output=True, check=True).stdout
    files = {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for m in tar.getmembers():
            if m.isfile():
                files[m.name] = tar.extractfile(m).read()
    return files


def node_strips_types():
    """Whether a Node.js that runs TypeScript as it is (22.6 and later with
    --experimental-strip-types, 23.6 and later by default) is on PATH."""
    try:
        out = subprocess.run(["node", "--version"], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return False
    m = re.fullmatch(r"v(\d+)\.(\d+)\.\d+\s*", out)
    return bool(m) and (int(m.group(1)), int(m.group(2))) >= (22, 6)


class RecordingTree(patch.Tree):
    """A tree that remembers what the patch wrote."""

    def __init__(self, root, written):
        super().__init__(root)
        self.written = written

    def write(self, rel, text):
        self.written.add(str(rel))
        super().write(rel, text)

    def write_bytes(self, rel, data):
        self.written.add(str(rel))
        super().write_bytes(rel, data)

    def remove(self, rel):
        self.written.add(str(rel))
        super().remove(rel)


@unittest.skipIf(not os.environ.get("CI") and upstream_files() is None,
                 "no checkout of the pinned upstream (ci/fetch-upstream.sh)")
class UpstreamTest(unittest.TestCase):
    """The patch on the commit upstream.env pins. CI fetches it first, and
    there these tests never skip."""

    @classmethod
    def setUpClass(cls):
        cls.files = upstream_files()
        if cls.files is None:
            raise AssertionError("no checkout of the pinned upstream in ./upstream (ci/fetch-upstream.sh)")
        cls.dir = tempfile.TemporaryDirectory()
        cls.root = pathlib.Path(cls.dir.name)
        for name, data in cls.files.items():
            p = cls.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        self.written = set()

    def tearDown(self):
        # Back to the pinned upstream: what the patch or a test wrote.
        for rel in self.written:
            if rel in self.files:
                (self.root / rel).write_bytes(self.files[rel])
            else:
                (self.root / rel).unlink(missing_ok=True)
        self.written.clear()

    def run_patch(self, url="wss://pluma.chat/apiws", edges=""):
        c = config(args={"server_url": url, "edge_ws_urls": edges})
        tree = RecordingTree(self.root, self.written)
        patch.patch(tree, c)
        patch.verify(tree, c)
        return tree, c

    def test_patch(self):
        tree, c = self.run_patch()
        dc = tree.read(DC)
        self.assertIn("export const PLUMA_SERVER_PATH = 'wss://pluma.chat/apiws';\n", dc)
        self.assertNotIn("dcOptions", dc)
        self.assertIn(f"modulus: '{c.modulus}'", tree.read(RSA))
        self.assertNotIn("testPublicKeysHex", tree.read(RSA))
        app = tree.read(APP)
        self.assertIn("  id: 10004,\n", app)
        self.assertIn("export const BASE_DC_ID = 1;\n", tree.read(patch.BASE_DC))
        self.assertIn("export const MAIN_DOMAINS: string[] = [];\n", app)
        self.assertNotIn("isMainDomain) {", app)
        self.assertNotIn("loadScript(", tree.read("src/lib/telegramMeWebManager.ts"))
        self.assertIn("<title>{{title}}</title>", tree.read("index.html"))
        self.assertIn("title: 'Pluma',", tree.read("vite.config.ts"))
        for rel in ("public/site.webmanifest", "public/site_apple.webmanifest"):
            m = json.loads(tree.read(rel))
            self.assertEqual((m["name"], m["short_name"]), ("Pluma", "Pluma"))
            self.assertNotIn("scope_extensions", m)
            self.assertNotIn("gcm_sender_id", m)
            self.assertNotIn("screenshots", m)
        self.assertEqual(patch.load_env(self.root / ".env.production.local"), patch.TRANSPORT_FLAGS)

        # The brand.
        for rel, _ in patch.ICONS:
            self.assertEqual((self.root / "public" / rel).read_bytes(), (patch.BRAND / "web" / rel).read_bytes())
        self.assertFalse((self.root / "public" / patch.SCREENSHOT[0]).exists())
        index = tree.read("index.html")
        self.assertIn('<g id="logo" fill="none" stroke-linecap="round" style="stroke: var(--primary-text-color)"', index)
        self.assertIn('<path stroke-width="30" stroke-opacity="0.76" d="M180,382 L94.6,372"/>', index)
        self.assertIn('<meta name="msapplication-TileColor" content="#5b7a5e">', index)
        self.assertIn("'Login.Title': 'Sign in to Pluma',", tree.read("src/langSign.ts"))
        lang = tree.read("src/lang.ts")
        for s in ("'AppName': 'Pluma',", "'BoostingStars': 'Pluma Stars',",
                  "'Premium.Boarding.Peer.Title': '[%@](profile) is a subscriber of\\nPluma Premium',",
                  "'TelegramFeaturesUrl': 'https://t.me/TelegramTips',"):
            self.assertIn(s, lang)
        self.assertIn("  return `Pluma Web ${App.version} (${App.build})`;\n", app)
        self.assertNotIn("'ReportBug'", tree.read(SIDEBAR))
        self.assertIn("const url = 'plm://login?token=' +", tree.read("src/pages/cards/SignQRCard.tsx"))
        self.assertIn("url.match(/^plm:(?:\\/\\/)?(.+?)(?:\\?|$)/)", tree.read("src/lib/richTextProcessor/wrapUrl.ts"))
        self.assertIn("const PREFIX = 'plm://settings';", tree.read("src/lib/settingsSearch/link.ts"))
        theme = tree.read(THEME)
        for s in ("'primary-color': '#5b7a5e'", "'primary-color': '#9dbb9f'", "'surface-color': '#131513'",
                  "element.style.setProperty('--on-primary-color',"):
            self.assertIn(s, theme)
        state = tree.read(STATE)
        self.assertIn("accent_color: 0x5B7A5E,\n    message_colors: [0xE3EAE2],\n    outbox_accent_color: 0x5B7A5E,", state)
        self.assertIn("accent_color: 0x9DBB9F,\n    message_colors: [0x2C3A2D],\n    outbox_accent_color: 0xB2CEB4,", state)
        self.assertIn(".btn-color-primary {\n  background: var(--primary-color);\n  color: var(--on-primary-color);",
                      tree.read("src/scss/partials/_button.scss"))
        self.assertNotIn("#fff", tree.read(CHATLIST).split("&.active {", 1)[1].split("\n      }\n", 1)[0])
        # People's identity colours: blue is sage and cyan a teal, the other
        # five stay Telegram's; a dark theme has its own name colours.
        base = tree.read(BASE)
        for s in ('  @include avatar-color("cyan", #5BCBC4, #2C9C98); // pluma\n',
                  '  @include avatar-color("blue", #7FA082, #5B7A5E); // pluma\n',
                  '  @include avatar-color("red", #FF845E, #D45246);\n',
                  '  @include avatar-color("pink", #FF8AAC, #D95574);\n'):
            self.assertIn(s, base)
        colors = tree.read(PEER_COLORS)
        for s in ("const DialogColorsFg: Array<string[]> = [['#CC5049'], ['#D67722'], ['#955CDB'], ['#40A920'], "
                  "['#1F8A80'], ['#4F6E52'], ['#C7508B']];\n",
                  "const DialogColorsFgNight: {[colorId: number]: string[]} = {4: ['#53CCC6'], 5: ['#9DBB9F']};\n",
                  "const _DialogColorsFg = DialogColorsFg.slice();\n",
                  "    _DialogColorsFg.map((colors, colorId) => (isNight && DialogColorsFgNight[colorId]) || colors),\n",
                  "  if(isNight) {\n    newColors = replaceColors(newColors, peerColorOptions, true);\n"):
            self.assertIn(s, colors)
        for rel in (ARCHIVE, FEATURE_ICON):
            self.assertIn("background: linear-gradient(var(--peer-avatar-blue-top), var(--peer-avatar-blue-bottom));",
                          tree.read(rel))
        # The feature icon: the glyph is dark on the dark theme's accent and
        # white on its gradients, as on letter avatars.
        icon = tree.read(FEATURE_ICON)
        self.assertIn("  background-color: var(--primary-color);\n\n  color: var(--on-primary-color);\n", icon)
        for gradient in ("avatar", "archive", "stories"):
            self.assertIn(f"  &:global(.background-gradient-{gradient}) {{\n"
                          "    color: white; // pluma: a gradient, not the accent fill\n", icon)

        # The birthday banner: shown without Premium for sale, its tap opens
        # the chat or the list of today's birthdays, no gift anywhere.
        birthdays = tree.read(BIRTHDAYS)
        for s in ("import showPickUserPopup from '@components/popups/pickUser';\n",
                  "import appImManager from '@lib/appImManager';\n",
                  "  const canShowBirthdayContacts = () => (\n    promoDataLoaded() &&\n"
                  "    !dismissedSuggestions().has(BIRTHDAY_CONTACTS_TODAY_SUGGESTION_KEY)\n",
                  "  onMount(() => {\n    void loadContactBirthdays();\n  });\n",
                  "      openChat(contacts()[0].peerId);\n",
                  "    appImManager.setPeer({peerId});\n",
                  "    const todayPeerIds = contacts().map(({peerId}) => peerId);\n",
                  "      titleLangKey: 'SendMessageTitle',\n      peerType: ['custom'],\n",
                  "getMoreCustom: async() => ({result: todayPeerIds, isEnd: true}),",
                  "      onSelect: ([{peerId}]) => openChat(peerId)\n",
                  "<PendingSuggestion.Subtitle>{i18n('SendMessageTitle')}</PendingSuggestion.Subtitle>",
                  # Closing it stays as upstream has it.
                  "closable={props.onDismiss}",
                  "    rootScope.managers.appPromoManager.dismissSuggestion(BIRTHDAY_CONTACTS_TODAY_SUGGESTION_KEY);\n"):
            self.assertIn(s, birthdays)
        for s in ("Gift", "premium_purchase_blocked", "appConfig", "toastNew", "useAppState", "nearbyContacts",
                  "canLoadBirthdayContacts", "createEffect"):
            self.assertNotIn(s, birthdays)
        self.assertNotIn("setInnerPeer", birthdays)
        # The profile's Birthday row: a gift only while Premium is for sale.
        profile = tree.read(PROFILE)
        for s in ("PeerProfile.Birthday = () => {\n  const context = useContext(PeerProfileContext);\n"
                  "  const appConfig = useAppConfig();\n",
                  "    if(isToday() && !appConfig.premium_purchase_blocked) {\n"
                  "      return () => showSendGiftPopup({\n"):
            self.assertIn(s, profile)

        # Tags of Saved Messages: every tag gate asks savedTagsAvailable,
        # which is true; the other Premium checks of these files stay.
        self.assertIn("export default function savedTagsAvailable() {\n  return true;\n}\n", tree.read(SAVED_TAGS))
        imp = "import savedTagsAvailable from '@appManagers/utils/reactions/savedTagsAvailable';\n"
        for rel in (CONTEXT_MENU, BUBBLES, TOPBAR_SEARCH, REACTIONS_MENU):
            self.assertEqual(tree.read(rel).count(imp), 1, rel)
        menu = tree.read(CONTEXT_MENU)
        for s in ("      if(this.isTag && !savedTagsAvailable()) {\n",
                  "          if(!savedTagsAvailable() && tags) {\n",
                  "  private onAddTaskClick = async() => {\n    if(!rootScope.premium) {\n"):
            self.assertIn(s, menu)
        self.assertIn("        if(!savedTagsAvailable()) {\n          hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n",
                      tree.read(BUBBLES))
        search = tree.read(TOPBAR_SEARCH)
        for s in ("    const premium = savedTagsAvailable();\n",
                  "      if(!savedTagsAvailable()) {\n        hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n"):
            self.assertIn(s, search)
        for s in ("isPremium", "usePremium"):
            self.assertNotIn(s, search)
        self.assertIn("        savedTagsAvailable() ? 'Reactions.Tag.Description' : 'Reactions.Tag.PremiumHint',\n",
                      tree.read(REACTIONS_MENU))
        # How many tags a message takes stays the server's limit.
        self.assertIn("      this.apiManager.getLimit('reactions'),\n",
                      tree.read("src/lib/appManagers/appReactionsManager.ts"))
        users = [rel for rel in tree.sources() if "savedTagsAvailable" in tree.read(rel)]
        self.assertEqual(sorted(users), sorted([SAVED_TAGS, CONTEXT_MENU, BUBBLES, TOPBAR_SEARCH, REACTIONS_MENU]))

        # Links: pluma.chat is a link host of the app, its exact host only,
        # beside t.me and telegram.me; the links the client makes are on it.
        match = tree.read(MATCH_HOST)
        for s in ("export const PLUMA_LINK_HOST = 'pluma.chat';\n",
                  "  if(matchUrlHost(url, [PLUMA_LINK_HOST])?.subdomain === '') {\n"
                  "    // pluma: the site's own pages (its root, its sections, its files) open in the browser\n"
                  "    const first = url.pathname.split('/')[1].toLowerCase();\n"
                  "    if(!first || PLUMA_SITE_PATHS.has(first)) {\n      return;\n    }\n\n"
                  "    return {prefix: undefined};\n  }\n\n"
                  "  const match = matchUrlHost(url, TELEGRAM_LINK_HOSTS);\n",
                  "const TELEGRAM_LINK_HOSTS = ['t.me', 'telegram.me'];\n"):
            self.assertIn(s, match)
        # The pages of the site pluma.chat open in the browser: the same list
        # as the other clients have.
        self.assertIn("const PLUMA_SITE_PATHS = new Set(['iphone', 'ipad', 'android', 'mac', 'windows', 'linux', "
                      "'web', 'pero', 'app', 'en', 'dl', 'ios', 'collect', 'assets', '_l', '.well-known', "
                      "'favicon.svg', 'og.png', 'apple-touch-icon.png', '404.html', 'progress.json']);\n", match)
        self.assertIn("const T_ME = 'https://pluma.chat/';", tree.read("src/helpers/copyContact.ts"))
        self.assertIn("    let url = 'https://pluma.chat/';\n", menu)
        self.assertIn("  return `https://pluma.chat/+${phone}`;\n", tree.read("src/components/popups/myQrCode/link.ts"))
        self.assertIn("  return `https://pluma.chat/${username}/s/${storyId}`;\n",
                      tree.read("src/lib/appManagers/utils/stories/storyLink.ts"))
        business = tree.read("src/components/sidebarLeft/tabs/businessChatLinks.tsx")
        self.assertIn("copyLink('https://pluma.chat/' + path)", business)
        self.assertIn("a.textContent = 'pluma.chat/' + path;", business)
        # The tg: links of the new version.
        self.assertIn("'plm://sendgrams?to='", tree.read("src/lib/richTextProcessor/wrapRichText.ts"))
        self.assertIn("url.startsWith('plm://user?')", tree.read("src/components/chat/inputEditor/richMessage.ts"))
        self.assertIn("  'plm:',\n", tree.read("src/helpers/string/normalizeLinkUrl.ts"))
        self.assertIn("['http:', 'https:', 'plm:', 'tonsite:']",
                      tree.read("src/lib/appManagers/utils/richMessage/validateRichMessage.ts"))
        self.assertIn("element.href.replace(/^plm:(?:", tree.read("src/lib/internalLinkProcessor.ts"))
        # No help section in Settings or its search; the About text and the
        # version under it stay.
        settings = tree.read(patch.SETTINGS)
        for s in ("openTelegramFaq", "askQuestion", "AskAQuestion"):
            self.assertNotIn(s, settings)
        self.assertIn("<span dir=\"ltr\">{getAppVersionText()}</span>", settings)
        self.assertNotIn("TelegramFaq", tree.read(patch.SETTINGS_SEARCH))
        # No message about the version that names Telegram.
        self.assertFalse(list((tree.root / "public/changelogs").glob(f"*_{c.version}.md")))
        # What Settings hides while Premium cannot be bought is not in its search.
        for key in patch.SETTINGS_SEARCH_SALE_ROWS:
            self.assertIn(f"  'AppSettingsTab:{key}',\n", tree.read(patch.SETTINGS_SEARCH_OPENERS))
        self.assertIn("!SALE_ENTRIES.has(entry.id)", tree.read(patch.SETTINGS_SEARCH_REGISTRY))
        # Gifts have no entry.
        self.assertNotIn("id: 'gifts'", tree.read("src/components/popups/myQrCode.tsx"))
        self.assertIn("  return `https://pluma.chat/${username}`;\n", tree.read("src/helpers/qrCode/paintQrCode.ts"))
        self.assertEqual(tree.read("src/components/chat/bubbleParts/adminLogsResolver/index.tsx")
                         .count("pluma.chat/${action."), 4)
        self.assertIn("        url: exportedInvite.link.replace(/^https?:\\/\\//, '')\n", profile)
        self.assertIn("'GroupDescription3': 'Public links such as pluma.chat/title',", lang)
        # Kept: the links turned back into an in-app route, and Telegram's own.
        self.assertIn("element = wrapTelegramUrlToAnchor('t.me/' + username);",
                      tree.read("src/lib/richTextProcessor/wrapRichText.ts"))
        self.assertIn("'https://t.me/giftcode/' + slug", tree.read("src/components/popups/giftLink.tsx"))
        self.assertIn("'EditBot.Buttons.Caption': 'Use [@BotFather](https://t.me/botfather) to manage this bot.',", lang)

    def test_identity_colors(self):
        # A colour is one line of the table: a dark name colour that is the
        # light one needs none of its own.
        key, _, name = patch.IDENTITY_COLORS["blue"][2]
        self.assertEqual(key, "name")
        blue = patch.IDENTITY_COLORS["blue"][:3] + (("dark name", None, name),)
        with mock.patch.dict(patch.IDENTITY_COLORS, {"blue": blue}):
            tree, _ = self.run_patch()
        self.assertIn("const DialogColorsFgNight: {[colorId: number]: string[]} = {4: ['#53CCC6']};\n",
                      tree.read(PEER_COLORS))
        # An identity that is not one of the seven stops the patch.
        self.tearDown()
        with mock.patch.dict(patch.IDENTITY_COLORS, {"teal": patch.IDENTITY_COLORS["cyan"]}), \
                self.assertRaisesRegex(patch.PatchError, "IDENTITY_COLORS: 'teal'"):
            self.run_patch()

    def test_icon_changed(self):
        # An icon upstream replaced is one Pluma's render was not made for.
        rel = "public/assets/img/favicon.ico"
        self.written.add(rel)
        (self.root / rel).write_bytes(self.files[rel] + b"\0")
        with self.assertRaisesRegex(patch.PatchError, "favicon.ico"):
            self.run_patch()

    def test_dev_server(self):
        tree, _ = self.run_patch("ws://localhost:11443/apiws")
        self.assertIn("export const PLUMA_SERVER_PATH = 'ws://localhost:11443/apiws';\n", tree.read(DC))

    def test_edges(self):
        # Without edges, the server's URL is the only path.
        tree, _ = self.run_patch()
        dc = tree.read(DC)
        self.assertIn("export const PLUMA_SERVER_PATH = 'wss://pluma.chat/apiws';\n"
                      "export const PLUMA_EDGE_PATHS = new Map<string, string>();\n\n"
                      "export function constructTelegramWebSocketUrl(", dc)
        self.assertIn("  assertValidDcId(_dcId);\n  return plumaPaths.url(PLUMA_SERVER_PATH, PLUMA_EDGE_PATHS);\n}\n", dc)
        self.assertIn("import isValidDcId from '@lib/mtproto/isValidDcId';\n"
                      "import plumaPaths from '@lib/mtproto/pathSelector';\n", dc)
        self.assertNotIn("location.", dc)
        self.tearDown()
        tree, c = self.run_patch(edges=EDGES)
        self.assertIn("export const PLUMA_SERVER_PATH = 'wss://pluma.chat/apiws';\n"
                      "export const PLUMA_EDGE_PATHS = new Map<string, string>([\n"
                      "  ['a1b2.gcorecdn.com', 'wss://a1b2.gcorecdn.com/apiws'],\n"
                      "  ['ru.pluma.chat', 'wss://ru.pluma.chat/apiws']\n"
                      "]);\n\n"
                      "export function constructTelegramWebSocketUrl(", tree.read(DC))
        # A development build with an edge (a stand behind a TLS proxy).
        self.tearDown()
        tree, _ = self.run_patch("ws://localhost:11443/apiws", "wss://edge.pluma.test/apiws")
        self.assertIn("export const PLUMA_SERVER_PATH = 'ws://localhost:11443/apiws';\n"
                      "export const PLUMA_EDGE_PATHS = new Map<string, string>([\n"
                      "  ['edge.pluma.test', 'wss://edge.pluma.test/apiws']\n"
                      "]);\n", tree.read(DC))

    def test_edges_are_verified(self):
        tree, c = self.run_patch(edges=EDGES)
        gcore = "  ['a1b2.gcorecdn.com', 'wss://a1b2.gcorecdn.com/apiws'],\n"
        for old, new, error in (
            # An edge lost, or under a host that is not its own.
            (gcore, "", "the WebSocket URLs are"),
            (gcore, gcore.replace("['a1b2.gcorecdn.com'", "['ru.pluma.chat'"), "the paths to the server are not the build's"),
            # An edge instead of the server's own URL.
            ("export const PLUMA_SERVER_PATH = 'wss://pluma.chat/apiws';\n",
             "export const PLUMA_SERVER_PATH = 'wss://ru.pluma.chat/apiws';\n", "the WebSocket URLs are"),
            # An edge not over TLS, or one more URL.
            ("'wss://ru.pluma.chat/apiws']", "'ws://ru.pluma.chat/apiws']", "the WebSocket URLs are"),
            (gcore, gcore + "  ['x.example.net', `wss://${location.host}/apiws`],\n", "the WebSocket URLs are"),
            # Not the chosen path, or a choice by the page's address here.
            ("  return plumaPaths.url(PLUMA_SERVER_PATH, PLUMA_EDGE_PATHS);\n",
             "  return PLUMA_EDGE_PATHS.get(location.host) ?? PLUMA_SERVER_PATH;\n",
             "the client does not connect by the path the worker chose"),
            ("  assertValidDcId(_dcId);\n", "  assertValidDcId(_dcId);\n  if(location.host) {}\n",
             "picks a URL by the page's address"),
        ):
            with self.subTest(error=error, new=new[:40]):
                text = tree.read(DC)
                self.assertEqual(text.count(old), 1)
                (self.root / DC).write_text(text.replace(old, new, 1), encoding="utf-8")
                try:
                    with self.assertRaisesRegex(patch.PatchError, "dcConfigurator.ts: " + re.escape(error)):
                        patch.verify(tree, c)
                finally:
                    (self.root / DC).write_text(text, encoding="utf-8")
        patch.verify(tree, c)
        # The patched tree of a build without edges, or with other ones.
        for edges in ("", "wss://ru.pluma.chat/apiws", "wss://ru.pluma.chat/apiws,wss://a1b2.gcorecdn.com/apiws,wss://e.example.net/apiws",
                      "wss://ru.pluma.chat/apiws,wss://a1b2.gcorecdn.com/apiws"):
            with self.subTest(edges=edges), self.assertRaisesRegex(patch.PatchError, "dcConfigurator.ts"):
                patch.verify(tree, config(args={"edge_ws_urls": edges}))

    def test_edges_damage(self):
        # Damage to the places the edges' edit relies on stops a build with edges too.
        for rel, old, new in DAMAGE:
            if rel != DC:
                continue
            with self.subTest(old=old[:60]):
                self.tearDown()
                text = self.files[rel].decode("utf-8")
                self.written.add(rel)
                (self.root / rel).write_text(text.replace(old, new), encoding="utf-8")
                with self.assertRaisesRegex(patch.PatchError, "dcConfigurator.ts"):
                    self.run_patch(edges=EDGES)

    def test_music_schema(self):
        """The Music section's schema on the pinned upstream (task 143): its lines
        for the serializer and the types, the capability in initConnection, which
        this build does not declare, and the chats loaded anew when it changes."""
        tree, c = self.run_patch()
        constructors, methods = patch.music_schema_lines()
        self.assertEqual((len(constructors), len(methods)), (52, 34))
        _, _, schema = patch.schema_json(tree.read(patch.SCHEMA_TS))
        _, _, before = patch.schema_json(self.files[patch.SCHEMA_TS].decode("utf-8"))
        self.assertEqual(schema["layer"], c.layer)
        self.assertEqual(schema["MTProto"], before["MTProto"])
        for kind, lines in (("constructors", constructors), ("methods", methods)):
            added = schema["API"][kind][len(before["API"][kind]):]
            self.assertEqual([x["id"] % (1 << 32) for x in added], [line[1] for line in lines])
            for x in added:
                self.assertTrue(-(1 << 31) <= x["id"] < 1 << 31, x)
        networker = tree.read(patch.NETWORKER)
        self.assertIn("            params: {_: 'jsonObject', value: [{_: 'jsonObjectValue', key: 'pluma_cdn', "
                      "value: {_: 'jsonNumber', value: 1}}, ...getMusicInitParams()]},\n", networker)
        self.assertIn("import {getMusicInitParams} from '@components/plumaMusic/schema'; // pluma\n", networker)
        # The build declares the section, and a state of an older build is told from this one's by 0.
        self.assertEqual(patch.music_capability(tree.read(patch.MUSIC_SCHEMA_TS)), 1)
        self.assertIn("  plumaMusicSchema: 0, // pluma", tree.read(patch.STATE_TS))
        state = tree.read(patch.LOAD_STATE)
        step = state[state.index("  VERSION: (writer: ReturnType<typeof StateWriter>) => {\n"):]
        step = step[:step.index("\n  },\n")]
        self.assertLess(step.index("if(writer.state.build !== BUILD"), step.index("if(writer.state.plumaMusicSchema !== MUSIC_CAPABILITY) {"))
        # Another initConnection, or the param somewhere else, is refused.
        for rel, old, new, error in (
            (patch.LOAD_STATE, "let promise:", "serializer.storeMethod('initConnection', {});\nlet promise:", "initConnection is sent from"),
            (patch.LOAD_STATE, "let promise:", "const x = {key: 'pluma_music'};\nlet promise:", "pluma_music is said in"),
            (patch.NETWORKER, ", ...getMusicInitParams()]}", "]}", "networker.ts"),
            (patch.SCHEMA_TS, '"predicate":"plumaMusicTrack"', '"predicate":"plumaMusicTracks"', "the constructors of the Music section"),
        ):
            with self.subTest(rel=rel, new=new[:40]):
                text = tree.read(rel)
                self.assertIn(old, text)
                (self.root / rel).write_text(text.replace(old, new, 1), encoding="utf-8")
                with self.assertRaisesRegex(patch.PatchError, error):
                    patch.verify(tree, c)
                (self.root / rel).write_text(text, encoding="utf-8")
        patch.verify(tree, c)

    @unittest.skipIf(not os.environ.get("CI") and not node_strips_types(), "no Node.js that strips types (22.6 or later)")
    def test_music_section(self):
        """The Music section in the app (tasks 144-148): it opens from the menu and
        the strip of folders behind its gate alone, and its tracks play as local
        messages upstream's own listening report knows nothing of."""
        tree, _ = self.run_patch()
        left = tree.read("src/components/sidebarLeft/index.ts")
        self.assertIn("      verify: async() => isMusicShown(await apiManagerProxy.getAppConfig())\n", left)
        self.assertLess(left.index("      text: 'SavedMessages',\n"), left.index("      text: 'Pluma.Music.Title',\n"))
        self.assertLess(left.index("      text: 'Pluma.Music.Title',\n"), left.index("      text: 'MyStories.Title',\n"))
        # The menu keeps the contacts: Web K has no tab bar they would leave.
        self.assertEqual(left.count("      text: 'Contacts',\n"), 1)
        strip = tree.read("src/components/sidebarLeft/foldersSidebarContent/index.tsx")
        self.assertIn("      <Show when={isMusicShown(useAppConfig())}>\n", strip)
        self.assertIn("      if(isMusicMid(details.message.mid)) this.musicListenTracker.finish();\n",
                      tree.read("src/components/appMediaPlaybackController.ts"))
        # A chat opened from anywhere closes the section of a wide window, which lies over the chats.
        im = tree.read("src/lib/appImManager.ts")
        opened = im[im.index("  public async setInnerPeer("):]
        self.assertLess(opened.index("    leaveForChat(); // pluma"), opened.index("    // * reuse current chat\n"))
        self.assertEqual(im.count("coversChats()"), 3)
        # Another door, or a gate that is not both, is refused.
        for rel, old, new, error in (
            ("src/components/plumaMusic/schema.ts", "  return capability > 0 && !!(appConfig as ",
             "  return capability > 0 || !!(appConfig as ", "not the file of music/web"),
            ("src/lib/appImManager.ts", "export class AppImManager",
             "const x = () => appSidebarLeft.openMusic();\nexport class AppImManager", "is opened from"),
            ("src/lib/storages/references.ts", "      case 'plumaTrack': // pluma\n", "      case 'plumaTracks':\n", "is not there"),
        ):
            with self.subTest(rel=rel):
                text = tree.read(rel)
                self.assertIn(old, text)
                (self.root / rel).write_text(text.replace(old, new, 1), encoding="utf-8")
                with self.assertRaisesRegex(patch.PatchError, error):
                    patch.verify(tree, _)
                (self.root / rel).write_text(text, encoding="utf-8")

    def test_music_chats(self):
        """The Music section in the chats (tasks 150-155): its doors stand behind the
        section's gate, what a person listens to never takes the place of typing, and
        the downloads are out of the reach of the cleaner of the cache."""
        tree, c = self.run_patch()
        self.assertIn("isMusicShown(", tree.read("src/components/chat/input.ts"))
        self.assertIn("        if(isMusicShown(await apiManagerProxy.getAppConfig())) {\n"
                      "          addRow('inputPrivacyKeyPlumaListening',",
                      tree.read("src/components/sidebarLeft/tabs/privacyAndSecurity.tsx"))
        self.assertIn("      if(!typingEl && listening) typingEl = getListeningStatus(", tree.read("src/lib/appImManager.ts"))
        # The cleaner clears the storages it names; the last logout clears every one of the config.
        self.assertNotIn("plumaMusic", tree.read("src/lib/constants.ts"))
        storage = tree.read("src/lib/files/cacheStorage.ts")
        self.assertIn("  plumaMusic: {\n    encryptable: false\n  }\n} satisfies", storage)
        self.assertIn("const storageNames = Object.keys(cacheStorageDbConfig) as CacheStorageDbName[];", storage)
        rel = "src/lib/appManagers/apiManager.ts"
        text = tree.read(rel)
        (self.root / rel).write_text(text.replace("        await wipeDownloads(userId)", "        await wipeNothing(userId)"),
                                     encoding="utf-8")
        with self.assertRaisesRegex(patch.PatchError, "the Music section in the chats"):
            patch.verify(tree, c)

    def test_music_types_are_the_generators(self):
        """layer.d.ts has what upstream's own generator makes of the schema with
        the section's lines: the same types, fields and maps. The order in a type
        differs, as the generator adds tweb's own constructors after the schema's."""
        def blocks(text):
            out = {}
            for block in re.split(r"\n\n(?=export |/\*\*)", text.strip()):
                block = re.sub(r"^/\*\*.*?\*/\n", "", block, flags=re.S)
                head, _, body = block.partition("\n")
                if head.startswith("export type ") and " | " in head:
                    name, _, union = head.rstrip(";").partition(" = ")
                    head, body = name, sorted(union.split(" | "))
                elif head.startswith("export namespace "):
                    body = sorted(re.split(r"\n\n", body.removesuffix("\n}")))
                elif head.startswith("export interface "):
                    body = sorted(body.splitlines())
                self.assertNotIn(head, out)
                out[head] = body
            return out

        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            for rel, data in self.files.items():
                if rel.startswith("src/scripts/"):
                    (root / rel).parent.mkdir(parents=True, exist_ok=True)
                    (root / rel).write_bytes(data)
            path = root / "src/scripts/in/schema.json"
            schema = json.loads(path.read_text(encoding="utf-8"))
            for kind, key, lines in zip(("constructors", "methods"), ("predicate", "method"), patch.music_schema_lines()):
                schema["API"][kind] += json.loads(f"[{patch.music_schema_json(key, lines)[1:]}]")
            path.write_text(json.dumps(schema), encoding="utf-8")
            subprocess.run(["node", str(root / "src/scripts/generate_mtproto_types.js"), f"{root}/"], check=True, capture_output=True)
            made = blocks((root / "layer.d.ts").read_text(encoding="utf-8"))
        ours = blocks(patch.music_layer(self.files[patch.LAYER_TS].decode("utf-8")))
        self.assertEqual(set(ours), set(made))
        for head, body in made.items():
            self.assertEqual(ours[head], body, head)

    def test_damage(self):
        for rel, old, new in DAMAGE:
            with self.subTest(rel=rel, old=old[:60]):
                self.tearDown()
                text = self.files[rel].decode("utf-8")
                self.assertIn(old, text, "the damage does not apply to the pinned upstream")
                self.written.add(rel)
                (self.root / rel).write_text(text.replace(old, new), encoding="utf-8")
                with self.assertRaises(patch.PatchError) as e:
                    self.run_patch()
                self.assertIn(pathlib.PurePath(rel).name, str(e.exception))

    def test_no_gift_entries(self):
        tree, _ = self.run_patch()
        self.assertIn("const hasGift = false;", tree.read("src/components/chat/input.ts"))
        self.assertNotIn("hasGift = good", tree.read("src/components/chat/input.ts"))
        links = tree.read("src/lib/internalLinkProcessor.ts")
        self.assertNotIn("return showSendGiftPicker();", links)
        self.assertNotIn("return showSendGiftPopup(", links)

    def test_no_way_to_an_emoji_status(self):
        tree, _ = self.run_patch()
        web_app = tree.read("src/components/webApp.tsx")
        self.assertIn("if(true) { // pluma: the server does not serve account.updateEmojiStatus\n"
                      "      telegramWebView.dispatchWebViewEvent('emoji_status_failed', {error: 'SERVER_ERROR'});\n", web_app)
        self.assertNotIn("bot_can_manage_emoji_status) {", web_app)
        self.assertNotIn("feature: 'emoji_status'", tree.read("src/lib/internalLinkProcessor.ts"))

    def test_no_telegram_site_on_screens(self):
        tree, _ = self.run_patch()
        lang = tree.read("src/lang.ts")
        self.assertIn("'ChatList.Main.EmptyPlaceholder.SubtitleNoContacts': "
                      "'Use Pluma app on your Android or iOS device to sync your contacts',", lang)
        self.assertIn("respond to the messages you receive.',\n", lang)
        automation = tree.read("src/components/sidebarLeft/tabs/chatAutomation.tsx")
        self.assertNotIn("telegram.org", automation)
        self.assertNotIn("learnMoreAnchor", automation)
        # A message or a video the browser cannot show sends the user to
        # Pluma's site, not to Telegram's apps.
        for key in ("Message.Unsupported.Desktop", "Message.Unsupported.Mobile", "Video.Unsupported.Desktop",
                    "Video.Unsupported.Mobile"):
            with self.subTest(key=key):
                line = next(line for line in lang.split("\n") if line.startswith(f"  '{key}': "))
                self.assertIn("(https://pluma.chat/)", line)
                self.assertIn("Pluma Web", line)
                self.assertNotIn("telegram.org", line)
        self.assertIn("Try [pluma.chat](https://pluma.chat/)__',", lang)

    def test_premium_stickers(self):
        tree, _ = self.run_patch()
        self.assertIn("export default function premiumStickersAvailable() {\n  return true;\n}\n", tree.read(patch.PREMIUM_STICKERS))
        for rel, _, new in patch.PREMIUM_STICKER_GATES:
            with self.subTest(rel=rel):
                self.assertIn(new, tree.read(rel))
                self.assertEqual(tree.read(rel).count(patch.PREMIUM_STICKERS_IMPORT), 1)
        # Only the gates and the file of the function know it.
        users = [rel for rel in tree.sources() if "premiumStickersAvailable" in tree.read(rel)]
        self.assertEqual(sorted(users), sorted([patch.PREMIUM_STICKERS, *[rel for rel, _, _ in patch.PREMIUM_STICKER_GATES]]))
        # The Premium effects of the send menu stay Premium's.
        self.assertIn("if(!rootScope.premium && !reactionsMenu.freeCustomEmoji.has(stickerDocId)) {",
                      tree.read("src/components/chat/sendContextMenu.ts"))

    def test_premium_stickers_verify(self):
        tree, c = self.run_patch()
        for rel, old, new in patch.PREMIUM_STICKER_GATES:
            with self.subTest(rel=rel):
                text = tree.read(rel)
                self.written.add(rel)
                (self.root / rel).write_text(text.replace(new, old), encoding="utf-8")
                with self.assertRaisesRegex(patch.PatchError, rel):
                    patch.verify(tree, c)
                (self.root / rel).write_text(text, encoding="utf-8")
        text = tree.read(patch.PREMIUM_STICKERS)
        (self.root / patch.PREMIUM_STICKERS).write_text(text.replace("return true", "return false"), encoding="utf-8")
        with self.assertRaisesRegex(patch.PatchError, patch.PREMIUM_STICKERS):
            patch.verify(tree, c)
        (self.root / patch.PREMIUM_STICKERS).write_text(text, encoding="utf-8")

    def test_login_code_screens(self):
        tree, _ = self.run_patch()
        lang = tree.read(patch.LANG_SIGN)
        # The real Telegram in Pluma's strings; the rest is renamed.
        self.assertIn("  'Pluma.Code.SentTelegram': '**Check Telegram**\\nWe\\'ve sent the code for **%s** to your "
                      "Telegram, in a message from the Pluma account.',\n", lang)
        self.assertIn("  'Pluma.Code.NotDelivered': '**Code didn\\'t reach Telegram**\\nThe code for **%s** didn\\'t "
                      "reach your Telegram. Let Telegram find you by your number: **Settings → Privacy and Security → "
                      "Phone Number → Who can find me by my number? → Everybody**.\\n\\nNo Telegram? Ask the "
                      "administrator for the code and enter it here.',\n", lang)
        for line in ("  'Pluma.Code.OpenTelegram': 'Open Telegram',", "  'Pluma.Code.NotReceived': '[Didn\\'t get the code?]()',",
                     "  'Pluma.Code.OpenTelegramSettings': 'Open Telegram settings',",
                     "  'Pluma.Code.SendAgainIn': 'Send again in %s',", "  'Pluma.Code.SendAgain': '[Send again]()',",
                     "  'Pluma.Code.Sending': 'Sending…',", "  'Pluma.Code.AskAdministrator': 'Ask the administrator',",
                     "  'Pluma.Code.AskAdministratorText': 'Ask the Pluma administrator for your code and enter it here.',",
                     "  'Login.Code.SentInApp': 'We have sent you a message in Pluma\\nwith the code.',",
                     "  'Login.Title': 'Sign in to Pluma',"):
            self.assertIn(line + "\n", lang)
        card = tree.read(patch.AUTH_CODE)
        self.assertIn("const TELEGRAM_CHAT_LINK = /^tg:\\/\\/resolve\\?domain=\\w+$/;\n", card)
        self.assertIn("const TELEGRAM_PHONE_PRIVACY_LINK = 'tg://settings/phone_privacy';\n", card)
        self.assertIn("        button = {url: TELEGRAM_PHONE_PRIVACY_LINK, text: 'Pluma.Code.OpenTelegramSettings'};\n", card)
        self.assertIn("          button = {url: type.url, text: 'Pluma.Code.OpenTelegram'};\n", card)
        self.assertIn("      }, 'UtyanSearch').then((animation) => {\n", card)
        self.assertNotIn("jolly_roger", card)
        # The errors of a resend: the expired code back to the number, the
        # administrator's code with the row gone, a flood wait held back to its
        # end; and no answer applied once the card has gone.
        self.assertIn("    if(err.type === 'PHONE_CODE_EXPIRED') {\n"
                      "      toastNew({langPackKey: 'PHONE_CODE_EXPIRED'});\n"
                      "      navigate({name: 'signIn'});\n", card)
        self.assertIn("      sentCode = {...sentCode, next_type: undefined};\n"
                      "      persistSentCode();\n"
                      "      updateResend();\n"
                      "      showSimpleConfirmationPopup({\n"
                      "        titleLangKey: 'Pluma.Code.AskAdministrator',\n"
                      "        descriptionLangKey: 'Pluma.Code.AskAdministratorText',\n", card)
        self.assertIn("      sentCode.resend_deadline = tsNow(true) + floodWait.waitTime;\n", card)
        self.assertIn("      if(handlePlumaResendError(err)) {\n        return;\n      }\n\n"
                      "      console.error('auth.resendCode error:', err);\n", card)
        self.assertIn("      resending = false;\n"
                      "      // pluma: an answer that comes after the card has gone is dropped, as its error is: applied, it\n"
                      "      // would store the code card's state again and start a countdown that nothing stops\n"
                      "      if(isGone()) {\n        return;\n      }\n\n"
                      "      return continueLogin(code, {\n", card)
        self.assertIn("    | 'SEND_CODE_UNAVAILABLE'\n", tree.read("src/global.d.ts"))
        self.assertIn("export function getPlumaResendLangKeys(sentCode: SentCode)", tree.read(patch.SENT_CODE))

    def test_login_code_screens_verify(self):
        tree, c = self.run_patch()
        # Each edit, undone.
        for rel, old, new in patch.LOGIN_CODE_EDITS:
            with self.subTest(rel=rel, new=new[:60]):
                text = tree.read(rel)
                (self.root / rel).write_text(text.replace(new, old), encoding="utf-8")
                with self.assertRaisesRegex(patch.PatchError, rel):
                    patch.verify(tree, c)
                (self.root / rel).write_text(text, encoding="utf-8")
        card = tree.read(patch.AUTH_CODE)
        lang = tree.read(patch.LANG_SIGN)
        for rel, text, damaged, error in (
            # A Telegram app's link twice, and one more of them.
            (patch.AUTH_CODE, card, card + "const again = 'tg://settings/phone_privacy';\n", "the Telegram app's link"),
            (patch.AUTH_CODE, card, card + "const chat = 'tg://resolve?domain=';\n", "a tg: link"),
            # Fragment's sticker back.
            (patch.AUTH_CODE, card, card + "const sticker = 'jolly_roger';\n", "jolly_roger"),
            # One of Pluma's strings twice, and another one naming Telegram.
            (patch.LANG_SIGN, lang, lang.replace(patch.LOGIN_CODE_STRING_LINES[-1] + "\n",
                                                 patch.LOGIN_CODE_STRING_LINES[-1] + "\n  'Pluma.Code.OpenTelegram': 'Open Telegram',\n"),
             "Pluma.Code.OpenTelegram"),
            (patch.LANG_SIGN, lang, lang.replace("'Open Telegram settings'", "'Open Telegram settings now'"), "still says Telegram"),
        ):
            with self.subTest(error=error):
                (self.root / rel).write_text(damaged, encoding="utf-8")
                with self.assertRaisesRegex(patch.PatchError, error):
                    patch.verify(tree, c)
                (self.root / rel).write_text(text, encoding="utf-8")

    def test_update_prompts(self):
        tree, c = self.run_patch()
        side = tree.read(patch.UPDATE_SIDEBAR)
        self.assertNotIn("fetch('version'", side)
        self.assertIn("        fetch('pluma-version', {cache: 'no-cache'})\n", side)
        self.assertIn("      const CHECK_UPDATE_INTERVAL = 900e3;\n", side)
        self.assertIn("deployed.build === App.plumaBuild", side)
        self.assertIn("deployed.epoch > App.plumaRequiredEpoch", side)
        self.assertIn("      document.addEventListener('visibilitychange', onShown);\n"
                      "      window.addEventListener('focus', onShown);\n", side)
        self.assertIn("import {showDeactivatedScreen} from '@/pages/deactivatedScreen';\n", side)
        app = tree.read(patch.UPDATE_APP)
        self.assertIn(f"  plumaBuild: '{BUILD_ID}',\n  plumaRequiredEpoch: 0,\n", app)
        lang = tree.read("src/lang.ts")
        self.assertIn("  'Pluma.Update.Required.Title': 'Update required',\n", lang)
        self.assertIn("  'Pluma.Update.Required.Subtitle': 'This version can no longer be used.\\nClick anywhere to reload "
                      "this tab.',\n", lang)
        release = json.loads(tree.read(patch.RELEASE_FILE))
        self.assertEqual(release, {"build": BUILD_ID, "epoch": 0})
        # The site's file is one upstream's build keeps (keepAsset.js, which
        # ci/build.sh follows), and one the service worker does not cache.
        name = pathlib.PurePath(patch.RELEASE_FILE).name
        self.assertIn("version", name)
        self.assertIsNone(re.search(patch.SERVICE_WORKER_CACHED.strip("/"), "https://web.pluma.chat/" + name))
        self.assertIsNotNone(re.search(patch.SERVICE_WORKER_CACHED.strip("/"), "https://web.pluma.chat/a.json?1"))
        # A mandatory release: the epoch of config/app.env in the build and the site.
        self.tearDown()
        c = config(app={"PLUMA_REQUIRED_EPOCH": "2"})
        tree = RecordingTree(self.root, self.written)
        patch.patch(tree, c)
        patch.verify(tree, c)
        self.assertIn("  plumaRequiredEpoch: 2,\n", tree.read(patch.UPDATE_APP))
        self.assertEqual(json.loads(tree.read(patch.RELEASE_FILE)), {"build": BUILD_ID, "epoch": 2})

    def test_update_prompts_upstream_file(self):
        # A file of that name from upstream is one the patch would overwrite.
        self.written.add(patch.RELEASE_FILE)
        (self.root / patch.RELEASE_FILE).write_text("{}\n", encoding="utf-8")
        with self.assertRaisesRegex(patch.PatchError, "pluma-version"):
            self.run_patch()

    def test_update_prompts_verify(self):
        tree, c = self.run_patch()
        # Each edit, undone.
        for rel, old, new in ((patch.UPDATE_SIDEBAR, *patch.UPDATE_CHECK), (patch.UPDATE_SIDEBAR, *patch.UPDATE_IMPORT),
                              (patch.UPDATE_APP, *patch.update_app_edit(c))):
            with self.subTest(rel=rel, new=new[:60]):
                text = tree.read(rel)
                (self.root / rel).write_text(text.replace(new, old), encoding="utf-8")
                with self.assertRaisesRegex(patch.PatchError, rel):
                    patch.verify(tree, c)
                (self.root / rel).write_text(text, encoding="utf-8")
        side = tree.read(patch.UPDATE_SIDEBAR)
        lang = tree.read("src/lang.ts")
        app = tree.read(patch.UPDATE_APP)
        other = "src/components/sidebarLeft/tabs/settings.tsx"
        settings = tree.read(other)
        for rel, text, damaged_text, error in (
            # Upstream's check back, somewhere else.
            (other, settings, settings + "fetch('version', {cache: 'no-cache'});\n", "asks the site's version"),
            (other, settings, settings + 'fetch(\n  "./version");\n', "asks the site's version"),
            # Another reader of the release.
            (other, settings, settings + "fetch('pluma-version');\n", "only the update prompts"),
            (other, settings, settings + 'fetch(`./pluma-version`);\n', "only the update prompts"),
            # A string gone, and one twice.
            ("src/lang.ts", lang, lang.replace(patch.UPDATE_STRING_LINES[0] + "\n", ""), "Pluma.Update.Required.Title"),
            ("src/lang.ts", lang, lang.replace(patch.UPDATE_STRING_LINES[1] + "\n", patch.UPDATE_STRING_LINES[1] + "\n" * 2
                                               + patch.UPDATE_STRING_LINES[1] + "\n"), "Pluma.Update.Required.Subtitle"),
            # The build of another commit or epoch in the code.
            (patch.UPDATE_APP, app, app.replace(BUILD_ID, "f" * 40), "app.ts"),
            (patch.UPDATE_APP, app, app.replace("plumaRequiredEpoch: 0,", "plumaRequiredEpoch: 1,"), "app.ts"),
            # The sidebar's check twice.
            (patch.UPDATE_SIDEBAR, side, side + patch.UPDATE_CHECK[1], "update prompts"),
        ):
            with self.subTest(error=error, rel=rel):
                (self.root / rel).write_text(damaged_text, encoding="utf-8")
                with self.assertRaisesRegex(patch.PatchError, error):
                    patch.verify(tree, c)
                (self.root / rel).write_text(text, encoding="utf-8")
        # The site's release: of another build or epoch, or gone.
        release = self.root / patch.RELEASE_FILE
        for text in (json.dumps({"build": "f" * 40, "epoch": 0}) + "\n", json.dumps({"build": BUILD_ID, "epoch": 1}) + "\n", None):
            with self.subTest(release=text):
                if text is None:
                    release.unlink()
                else:
                    release.write_text(text, encoding="utf-8")
                with self.assertRaisesRegex(patch.PatchError, "pluma-version"):
                    patch.verify(tree, c)
                release.write_text(patch.release_file(c), encoding="utf-8")

    def test_verified_badge(self):
        tree, c = self.run_patch()
        # The rosette is the accent, sage in Pluma's themes, and its check
        # what sits on the accent; the profile's grey one keeps a white check.
        base = tree.read(BASE)
        self.assertIn("  &-check {\n    fill: var(--on-primary-color); // pluma: what sits on the accent\n  }\n\n"
                      "  &-background {\n    fill: var(--primary-color);\n  }\n", base)
        self.assertIn("      &-background {\n        fill: currentColor;\n      }\n\n"
                      "      &-check {\n        fill: #fff; // pluma: a grey rosette, not the accent fill\n      }\n",
                      tree.read("src/scss/partials/_profile.scss"))
        # The selected chat turns the rosette over in what sits on the accent.
        active = tree.read(CHATLIST).split("&.active {", 1)[1].split("\n      }\n", 1)[0]
        self.assertIn("        .verified-icon {\n          &-background {\n"
                      "            fill: var(--on-primary-color) !important;\n", active)
        # Each edit undone, and a white check on the accent added elsewhere.
        for rel, old, new in patch.VERIFIED_BADGE:
            with self.subTest(rel=rel):
                text = tree.read(rel)
                (self.root / rel).write_text(text.replace(new, old), encoding="utf-8")
                with self.assertRaisesRegex(patch.PatchError, pathlib.PurePath(rel).name):
                    patch.verify(tree, c)
                (self.root / rel).write_text(text, encoding="utf-8")
        rel = "src/scss/partials/_chatBubble.scss"
        text = tree.read(rel)
        self.written.add(rel)
        (self.root / rel).write_text(text + ".bubble .verified-icon {\n  &-check {\n    fill: white;\n  }\n}\n",
                                     encoding="utf-8")
        with self.assertRaisesRegex(patch.PatchError, "_chatBubble.scss: 1 white checks"):
            patch.verify(tree, c)

    def test_service_account(self):
        tree, c = self.run_patch()
        # A support account reads "service account": the text of the string
        # its status is, whose other languages the server's pack has.
        lang = tree.read("src/lang.ts")
        self.assertIn("  'SupportStatus': 'service account',\n", lang)
        self.assertNotIn("'support'", lang)
        self.assertIn("      if(user.pFlags.support) {\n        key = 'SupportStatus';\n", tree.read(patch.USER_STATUS))
        # The account of service notifications keeps its own line.
        self.assertIn("  'Peer.ServiceNotifications': 'service notifications',\n", lang)
        # Telegram's text back, the status given another string, the string
        # shown for something else.
        for rel, old, new, error in (
            ("src/lang.ts", "'service account'", "'support'", "lang.ts: a support account is not a service account"),
            (patch.USER_STATUS, "key = 'SupportStatus';", "key = 'Bot';", "getUserStatusString.ts: the status of a support"),
            (PROFILE, "\n", "\nconst supportStatus = () => i18n('SupportStatus');\n", "peerProfile.tsx: 1 uses of 'SupportStatus'"),
        ):
            with self.subTest(error=error):
                text = tree.read(rel)
                (self.root / rel).write_text(text.replace(old, new, 1), encoding="utf-8")
                with self.assertRaisesRegex(patch.PatchError, error):
                    patch.verify(tree, c)
                (self.root / rel).write_text(text, encoding="utf-8")
        # A mention in a comment is none.
        (self.root / PROFILE).write_text(tree.read(PROFILE) + "// 'SupportStatus' is the status of a support account\n",
                                         encoding="utf-8")
        patch.verify(tree, c)

    def test_e2e_group_calls(self):
        tree, c = self.run_patch()
        # A chat's call is joined the end-to-end way, by its id and access hash, with its chat and its speaker
        # invite, and as the account; the legacy join is left to nothing.
        calls = tree.read(patch.GROUP_CALLS)
        self.assertIn("    await this.joinConference({\n      input: groupCallToInput(groupCall),\n"
                      "      selfUserId: BigInt(account.myId),\n      chatId,\n", calls)
        self.assertNotIn("this.joinGroupCallInternal(", calls)
        self.assertIn("          inviteHash: opts.inviteHash,\n          e2ePublicKey: opts.publicKey,\n", calls)
        self.assertIn("    return instance.isE2e ?\n      this.recoverConference(instance, reason) :\n", calls)
        instance = tree.read(patch.GROUP_CALL)
        self.assertIn("    return this.isE2e && (!this.chatId || this.chatId === NULL_PEER_ID);\n", instance)
        self.assertNotIn("getGroupCallJoinAs(", tree.read(patch.JOIN_AS))
        self.assertNotIn("getGroupCallJoinAs(", tree.read(patch.CALL_SETTINGS))
        # A browser without RTCRtpScriptTransform is told so on both ways into a chat's call.
        im = tree.read(patch.IM_MANAGER)
        self.assertEqual(im.count("        toastNew({langPackKey: 'ConferenceCall.Unsupported'});\n"), 2)
        self.assertIn("'ConferenceCall.Unsupported': 'Encrypted group calls are not supported in this browser. "
                      "Open this call in a supported Pluma app.',", tree.read("src/lang.ts"))
        # No RTMP stream to start or watch.
        self.assertIn("const IS_LIVE_STREAM_SUPPORTED = false;\n", tree.read(patch.LIVE_STREAM_SUPPORT))
        self.assertNotIn("watchLiveStream", im)
        self.assertNotIn("openRtmpCallViewer", im)
        # Leaving a chat's call for another names the chat's video chat.
        self.assertIn("    const fromType = currentCall.isConference ? 'Conference' : 'Voice';\n", im)
        # No recording to start or stop: the RTMP player's menu had the only entries.
        rtmp = tree.read(patch.RTMP_VIEWER)
        self.assertNotIn("Rtmp.MediaViewer.Menu.StartRecording", rtmp)
        self.assertNotIn("Rtmp.MediaViewer.Menu.StopRecording", rtmp)
        self.assertNotIn("showRtmpRecordPopup", rtmp)
        self.assertIn("            text: 'Rtmp.MediaViewer.Menu.StreamSettings',\n", rtmp)

        # The report, PlumaE2EStatus v1: over the main connection's data channel while it is open, every 5 s by
        # its own timer (none at once), numbered from 1 on each connection, exactly the fields of v1.
        connection = tree.read(patch.GROUP_CALL_CONNECTION)
        self.assertNotIn("sendDataChannelData({colibriClass: 'PlumaE2EStatus'", connection)
        self.assertIn("        this.dataChannel.send(serializeE2eStatusReport(++this.e2eStatusReportSeq, report));\n",
                      connection)
        self.assertIn("    }, E2E_STATUS_REPORT_INTERVAL_MS);\n  }\n", connection)
        self.assertNotIn("    send();\n", connection)
        self.assertIn("const E2E_STATUS_REPORT_INTERVAL_MS = 5000;\nconst E2E_STATUS_REPORT_MAX_LENGTH = 16384;\n",
                      connection)
        body = connection[connection.index("    const json = JSON.stringify({\n"):]
        body = body[:body.index("    });\n")]
        self.assertEqual(re.findall(r"^      (\w+)", body, re.M),
                         ["colibriClass", "v", "seq", "height", "lastBlock", "offset0", "offset1", "error",
                          "sendEpochs", "decryptEpochs", "unknownEpochs", "encrypted", "encryptFailed", "senders"])
        self.assertIn("      colibriClass: 'PlumaE2EStatus',\n      v: 1,\n", body)
        self.assertIn("    return {user, ok, unknownEpoch, tooOld, duplicate, failed, lastOkMs};\n", connection)
        instance = tree.read(patch.GROUP_CALL)
        self.assertIn("    return {...report, offset0: this.e2eChainOffsets[0], offset1: this.e2eChainOffsets[1]};\n",
                      instance)
        # The worker's counters are since the last report, which takes them; the epoch lists too.
        worker = tree.read(patch.E2E_WORKER)
        self.assertIn("    case 'takeE2eReport':\n", worker)
        self.assertNotIn("getE2eReport", worker)
        self.assertIn("    counters.ok = counters.unknownEpoch = counters.tooOld = counters.duplicate = "
                      "counters.failed = 0;\n", worker)
        self.assertIn("  decryptEpochs.clear();\n  unknownEpochs.clear();\n  encryptedFrames = encryptFailedFrames = 0;\n"
                      "  return report;\n", worker)
        self.assertIn("const E2E_REPORT_MAX_EPOCHS = 15;\nconst E2E_REPORT_MAX_UNKNOWN_EPOCHS = 8;\n"
                      "const E2E_REPORT_MAX_SENDERS = 100;\n", worker)
        self.assertIn("    countDecryptError(fromUserId, err, new Uint8Array(frame.data));", worker)
        self.assertIn("    countEncrypted(encrypted); // pluma: for the status report, before the frame takes the bytes\n"
                      "    frame.data = toFrameData(encrypted);\n", worker)
        self.assertIn("    countDecrypted(fromUserId, encrypted); // pluma: for the status report\n"
                      "    frame.data = toFrameData(decrypted);\n", worker)
        # A frame naming an epoch of ours whose key fails is no unknown epoch (tde2e Call::decrypt).
        self.assertIn("    if(!named.some((prefix) => own.has(prefix))) {\n      ++counters.unknownEpoch;\n", worker)
        for field in ("alreadyProcessed", "otherErrors", "encryptErrors", "broadcastOffset", "lastBlockHash: string",
                      "failure: number", "epochs: number[]", "decrypted: number"):
            with self.subTest(old_field=field):
                self.assertNotIn(field, worker + tree.read(patch.E2E_PROTOCOL) + connection)

        # Self-healing: a tde2e failure of a joined call rejoins, it does not leave; the chain behind and nothing
        # decrypted rejoin too; the controller waits 0, 2, 5 s and leaves at the fourth in 5 minutes.
        self.assertIn("        this.requestConferenceRecovery('e2e-failure');\n        return;\n", instance)
        self.assertNotIn("callFailed — leaving", instance)
        self.assertIn("        this.requestConferenceRecovery('chain-behind');\n", instance)
        self.assertIn("        this.requestConferenceRecovery('decrypt-stalled');\n", instance)
        self.assertIn("const E2E_CHAIN_BEHIND_MS = 12000;\n", instance)
        self.assertIn("const E2E_DECRYPT_STALL_MS = 15000;\n", worker)
        self.assertIn("const E2E_REJOINS_LIMIT = 3;\nconst E2E_REJOINS_PERIOD_MS = 5 * 60 * 1000;\n"
                      "const E2E_REJOIN_DELAYS_MS = [0, 2000, 5000];\nconst E2E_REJOIN_JITTER_MS = 1000;\n", calls)
        self.assertIn("          toastNew({langPackKey: 'PlumaCall.EncryptionFailed'});\n", calls)
        self.assertIn("  'PlumaCall.EncryptionFailed': 'The encryption of this call keeps failing, so you left it. "
                      "Join it again.',\n", tree.read("src/lang.ts"))

        # A join CONF_WRITE_CHAIN_INVALID refuses goes again on the last block: 10 refusals in a row end it only
        # when the last block read after each is the one the refused block was built on, 100 attempts at most
        # while the chain moves (ADR 0060 §5). The join hands the connection the block its own was built on.
        self.assertNotIn("maxRetries", connection)
        self.assertNotIn("Caps at 5 retries", connection)
        loop = connection[connection.index("    const maxStillRefusals = 10;\n"):]
        loop = loop[:loop.index("        rebuiltBlock = true;\n")]
        self.assertIn("    const maxAttempts = 100;\n", loop)
        self.assertIn("    let stillRefusals = 0;\n", loop)
        self.assertIn("    for(let attempt = 0; ; attempt++) {\n", loop)
        self.assertIn("        if(!isChainRace || attempt >= maxAttempts - 1) throw err;\n"
                      "        if(!rebuildBlock) throw err;\n"
                      "        const refusedOn = chainHead?.();\n"
                      "        const newBlock = await rebuildBlock();\n"
                      "        const builtOn = chainHead?.();\n"
                      "        const chainMoved = builtOn !== undefined && "
                      "(refusedOn === undefined || !bytesCmp(refusedOn, builtOn));\n"
                      "        stillRefusals = chainMoved ? 0 : stillRefusals + 1;\n"
                      "        if(stillRefusals >= maxStillRefusals) throw err;\n", loop)
        self.assertIn("import bytesCmp from '@helpers/bytes/bytesCmp';\n", connection)
        # A function cannot go to the worker, and the join's callbacks go once the join is done.
        self.assertIn("        e2eRebuildBlock: undefined,\n        e2eChainHead: undefined,\n", connection)
        self.assertIn("    this.options.e2eChainHead = undefined;\n", connection)
        self.assertEqual(calls.count("      joinChainHead = head.block;\n"), 2)
        self.assertIn("        rebuildBlock: rebuildJoinBlock,\n        chainHead: () => joinChainHead,\n", calls)
        self.assertIn("          e2eChainHead: opts.chainHead,\n", calls)

        sources = {rel: tree.read(rel) for rel in tree.sources()}
        patch.verify_e2e_group_calls(sources)
        # Each undone edit, and each new reader of a kind of call, way to the join-as list or to the RTMP
        # player, stops the check; a mention in a comment is none.
        for rel, old, new, error in (
            (patch.GROUP_CALLS, "\n", "\nvoid groupCallsController.joinGroupCallInternal(chatId, groupCallId);\n",
             "groupCallsController.ts: a group call is joined without end-to-end encryption"),
            (patch.GROUP_CALL_POPUP, "      if(instance.isConference) return {", "      if(instance.e2e) return {",
             "index.tsx: the edit of task 094 is not there"),
            (patch.LIVE_STREAM_SUPPORT, "= false;", "= true;", "liveStreamSupport.ts: the edit of task 094 is not there"),
            (patch.E2E_WORKER, "    countDecrypted(fromUserId, encrypted); // pluma: for the status report\n", "",
             "encrypt.worker.ts: the edit of task 094 is not there"),
            (patch.GROUP_CALL, "        this.requestConferenceRecovery('e2e-failure');\n",
             "        this.hangUpAfterFatalFailure();\n", "groupCallInstance.ts: the edit of task 094 is not there"),
            (patch.GROUP_CALL_CONNECTION, "        if(stillRefusals >= maxStillRefusals) throw err;\n", "",
             "groupCallConnectionInstance.ts: the edit of task 094 is not there"),
            (patch.GROUP_CALLS, "        chainHead: () => joinChainHead,\n", "",
             "groupCallsController.ts: the edit of task 094 is not there"),
            (patch.GROUP_CALL, "\n", "\nvoid this.requestConferenceRecovery('epoch-skew');\n",
             "groupCallInstance.ts: rejoins for ['epoch-skew'], which the self-healing has not sorted"),
            (patch.GROUP_CALL, "requestConferenceRecovery('sync-unrecoverable-locally')",
             "requestConferenceRecovery('sync-forbidden')",
             "rejoins for ['sync-forbidden', 'sync-unrecoverable-locally'], which the self-healing has not sorted"),
            (patch.RTMP_VIEWER, "\n", "\nvoid showRtmpRecordPopup();\n",
             "rtmp.ts: 1 ways to record a call, expected 0"),
            ("src/components/groupCall/index.tsx", "\n",
             "\nvoid instance.managers.appGroupCallsManager.startRecording(input, {});\n",
             "index.tsx: 1 ways to record a call, expected 0"),
            ("src/components/groupCall/index.tsx", "\n", "\nconst text = 'Rtmp.MediaViewer.Menu.StartRecording';\n",
             "index.tsx: 1 recording entries, expected 0"),
            ("src/components/groupCall/videoGrid.ts", "\n", "\nconst isConference = (instance: GroupCallInstance) => !!instance.e2e;\n",
             "videoGrid.ts: 1 reads of a call's e2e worker, expected 0"),
            (patch.IM_MANAGER, "\n", "\nconst isConference = (call: GroupCallInstance) => !!call?.e2e;\n",
             "appImManager.ts: 1 reads of a call's e2e worker, expected 0"),
            ("src/components/topbarCall.tsx", "\n", "\nconst conference = (i: GroupCallInstance) => i.isConference;\n",
             "topbarCall.tsx: 1 reads of isConference, expected 0"),
            ("src/components/groupCall/participantsList.ts", "\n",
             "\nvoid managers.appGroupCallsManager.getGroupCallJoinAs(peerId);\n",
             "participantsList.ts: 1 asks for the join-as list, expected 0"),
            ("src/components/chat/topbar.ts", "\n", "\nvoid openRtmpCallViewer(this.peerId);\n",
             "topbar.ts: 1 ways into the RTMP player, expected 0"),
            ("src/components/peerProfile.tsx", "\n", "\nshowRtmpStartStreamPopup({peerId});\n",
             "peerProfile.tsx: 1 ways to start an RTMP stream, expected 0"),
        ):
            with self.subTest(error=error):
                self.assertIn(old, sources[rel])
                changed = dict(sources, **{rel: sources[rel].replace(old, new, 1)})
                with self.assertRaisesRegex(patch.PatchError, re.escape(error)):
                    patch.verify_e2e_group_calls(changed)
        rel = "src/components/chat/topbar.ts"
        patch.verify_e2e_group_calls(dict(sources, **{rel: sources[rel] + "// openRtmpCallViewer(peerId) is gone\n"}))

    def test_call_colors(self):
        tree, c = self.run_patch()
        # The 1:1 call's backgrounds: the owner's three sets, the points in Telegram's order.
        self.assertIn("const GRADIENT_COLORS = {\n"
                      "  connecting: '3a4a3c,4f6e52,2c3a2d,5b7a5e',\n"
                      "  active:     '5b7a5e,6f8f72,4f6e52,7fa082',\n"
                      "  weak:       '8a5a44,a86b4c,7a4e3b,b97a55'\n"
                      "};\n", tree.read(patch.CALL_COLORS))
        # The group call's colours, which its screen, its lottie icons, the avatars' and the microphone's waves read.
        base = tree.read("src/scss/base.scss")
        for line in ("  --gc-button-unmuted-color: rgba(79, 110, 82, .92);\n", "  --gc-call-green-text-color: #9DBB9F;\n",
                     "  --gc-call-blue-text-color: #7FA082;\n", "  --gc-call-red-text-color: #B97A55;\n",
                     "  --gc-microphone-unmuted-from: #5B7A5E;\n", "  --gc-microphone-hand-to: #2C3A2D;\n",
                     # The panel is the dark theme's background, so its surface, the participants' section,
                     # stands out of it; the secondary text and a tile without video are the theme's too.
                     "  --gc-background-color: #0C0E0C;\n", "  --gc-secondary-text-color: #9AA29A;\n",
                     "  --gc-tile-background: #232623;\n"):
            with self.subTest(line=line):
                self.assertIn(line, base)
        # The state texts are sage inside the call's screens only: the root keeps Telegram's, which polls and the
        # markup's diff read, and the lottie icons read the sage ones from the root.
        self.assertIn("  --gc-green-text-color: #5CC85E;\n  --gc-blue-text-color: #3390ec;\n"
                      "  --gc-red-text-color: #ff595a;\n", base)
        for rel, head in (("src/scss/partials/popups/_groupCall.scss", ".popup-group-call {\n"),
                          (patch.CALL_POPUP, ".popup-call {\n")):
            with self.subTest(rel=rel):
                text = tree.read(rel)
                block = text[text.index(head):text.index("\n}\n", text.index(head))]
                self.assertIn("  --gc-green-text-color: var(--gc-call-green-text-color);\n", block)
                self.assertIn("  --gc-red-text-color: var(--gc-call-red-text-color);\n", block)
        self.assertIn("customProperties.getProperty(prefix + colorStr + '-text-color')",
                      tree.read("src/components/groupCall/index.tsx"))
        polls = tree.read("src/components/chat/bubbleParts/pollMessageContent/styles.module.scss")
        self.assertIn("background-color: var(--gc-green-text-color);", polls)
        self.assertNotIn("gc-call-", polls)
        self.assertIn("  color: var(--gc-red-text-color);\n", tree.read("src/scss/partials/_markup.scss"))
        # The plate over a chat.
        plate = tree.read(patch.CALL_PLATE)
        self.assertIn("  &.is-unmuted .topbar-call-center {\n    --pc-c1: #5B7A5E;\n", plate)
        self.assertIn("  &.is-muted-by-admin .topbar-call-center {\n    --pc-c1: #8A5A44;\n", plate)
        # The buttons keep Telegram's colours: Leave of a group call its red, Accept of a 1:1 call its green;
        # Decline and End the theme's danger colour, as upstream.
        self.assertIn("  --gc-button-leave-color: rgba(100, 50, 50, .92);\n", base)
        self.assertNotIn("rgba(122, 78, 59", base)
        popup = tree.read(patch.CALL_POPUP)
        self.assertIn("    &-red {\n      background-color: var(--danger-color) !important;\n    }\n", popup)
        self.assertIn("    &-green {\n      background-color: #5CC85E !important;\n    }\n", popup)
        self.assertIn("    &-red {\n      background-color: var(--gc-button-leave-color) !important;\n    }\n",
                      tree.read("src/scss/partials/popups/_groupCall.scss"))
        # Every other colour of a call is one of the palette's: what the edits put is sage, the call's other
        # colours (white, black, greys, the theme's own) are no colour of Telegram's calls.
        sage = {"3a4a3c", "4f6e52", "2c3a2d", "5b7a5e", "6f8f72", "7fa082", "8a5a44", "a86b4c", "7a4e3b", "b97a55",
                "9dbb9f"}
        # The panel, its secondary text and a tile without video: the dark theme's greys.
        neutral = {"0c0e0c", "9aa29a", "232623"}
        for rel, _, new in patch.CALL_COLOR_EDITS:
            for r, kept in patch.CALL_BUTTONS + (("src/scss/base.scss", patch.CALL_TEXT_OUTSIDE),):
                if r == rel:
                    new = new.replace(kept, "")
            for color in re.findall(r"#([0-9A-Fa-f]{6})\b|'([0-9a-f]{6}(?:,[0-9a-f]{6})*)'", new):
                for hex6 in ",".join(filter(None, color)).split(","):
                    with self.subTest(rel=rel, color=hex6):
                        self.assertIn(hex6.lower(), sage | neutral)

        sources = {rel: tree.read(rel) for rel in tree.sources()}
        patch.verify_call_colors(sources)
        # Telegram's call colours anywhere they could come back stop the check: a colour only calls have, in any
        # file; one calls share with something else, in a call's file or among the --gc-* colours; an undone edit.
        for rel, old, new, error in (
            (patch.CALL_COLORS, "3a4a3c,4f6e52,2c3a2d,5b7a5e", "568fd6,626ed5,a667d5,7664da",
             "index.tsx: the call is not in the sage palette"),
            ("src/components/groupCall/videoTile.ts", "\n", "\nconst speaking = '#00CB47';\n",
             "videoTile.ts: Telegram's call colour '00CB47' is still there"),
            ("src/scss/partials/popups/_groupCall.scss", "\n", "\n.x { color: rgba(27, 66, 42, .5); }\n",
             "_groupCall.scss: Telegram's call colour 'rgba(27, 66, 42,' is still there"),
            ("src/components/call/settingsPopup.scss", "\n", "\n.x { color: #3390EC; }\n",
             "settingsPopup.scss: Telegram's call colour '3390EC' is still there"),
            ("src/scss/base.scss", "  --gc-tile-background: #232623;\n",
             "  --gc-tile-background: #232623;\n  --gc-link-color: #3390ec;\n",
             "base.scss: Telegram's call colour '3390ec' is still there"),
            ("src/components/wallet/visual/card/background.ts", "\n", "\nconst glow = '#4EABF8';\n",
             "background.ts: Telegram's call colour '4EABF8' is still there"),
            # Telegram's dark greys of the group call.
            ("src/scss/base.scss", "  --gc-background-color: #0C0E0C;\n", "  --gc-background-color: #181818;\n",
             "base.scss: the call is not in the sage palette"),
            ("src/scss/base.scss", "  --gc-tile-background: #232623;\n",
             "  --gc-tile-background: #232623;\n  --gc-tile-border-color: #2c2c2e;\n",
             "base.scss: Telegram's call colour '2c2c2e' is still there"),
            ("src/scss/partials/popups/_groupCall.scss", "\n", "\n.x { color: #aaaaaa; }\n",
             "_groupCall.scss: Telegram's call colour 'aaaaaa' is still there"),
            # The buttons' colours anywhere but their buttons; a button that lost its colour.
            ("src/scss/base.scss", "  --gc-tile-background: #232623;\n",
             "  --gc-tile-background: #232623;\n  --gc-alert-color: rgba(100, 50, 50, 1);\n",
             "base.scss: Telegram's call colour 'rgba(100, 50, 50,' is still there"),
            (patch.CALL_POPUP, "\n", "\n.x { color: #5CC85E; }\n",
             "_call.scss: Telegram's call colour '5CC85E' is still there"),
            ("src/scss/partials/popups/_groupCall.scss", "\n", "\n.x { color: #5cc85e; }\n",
             "_groupCall.scss: Telegram's call colour '5cc85e' is still there"),
            ("src/scss/base.scss", "  --gc-button-leave-color: rgba(100, 50, 50, .92);\n",
             "  --gc-button-leave-color: rgba(122, 78, 59, .92);\n",
             "base.scss: a call's button does not keep Telegram's colour"),
            (patch.CALL_POPUP, "#5CC85E !important", "#9DBB9F !important",
             "_call.scss: a call's button does not keep Telegram's colour"),
            # The state texts recoloured outside the call's screens: at the root, as polls and the markup read them;
            # set again elsewhere; the sage ones read by polls.
            ("src/scss/base.scss", "  --gc-green-text-color: #5CC85E;\n", "  --gc-green-text-color: #9DBB9F;\n",
             "base.scss: the root's --gc-*-text-color, which polls and the markup read, do not keep Telegram's"),
            ("src/scss/base.scss", "  --gc-tile-background: #232623;\n",
             "  --gc-tile-background: #232623;\n  --gc-red-text-color: var(--gc-call-red-text-color);\n",
             "base.scss: the call's state texts are set or read outside a call's screen"),
            ("src/components/chat/bubbleParts/pollMessageContent/styles.module.scss",
             "background-color: var(--gc-green-text-color);", "background-color: var(--gc-call-green-text-color);",
             "styles.module.scss: the call's state texts are set or read outside a call's screen"),
            ("src/scss/partials/_markup.scss", ".markup-diff-delete {\n",
             ".markup-diff-delete {\n  --gc-red-text-color: #B97A55;\n",
             "_markup.scss: the call's state texts are set or read outside a call's screen"),
        ):
            with self.subTest(error=error):
                self.assertIn(old, sources[rel])
                changed = dict(sources, **{rel: sources[rel].replace(old, new, 1)})
                with self.assertRaisesRegex(patch.PatchError, re.escape(error)):
                    patch.verify_call_colors(changed)
        # A colour shared with the rest of the client stays where it means something else.
        rel = "src/components/wallet/wallet.module.scss"
        self.assertIn("3390ec", sources[rel].lower())
        patch.verify_call_colors(sources)

    def test_palette(self):
        tree, c = self.run_patch()
        # Links on a toast and in the media viewer, Undo of a paid reaction and of a changed price: the dark
        # theme's accent, as these are always dark.
        self.assertIn("  a {\n    color: #9DBB9F!important;", tree.read("src/scss/base.scss"))
        self.assertIn("    --link-color: #9DBB9F !important;", tree.read("src/components/mediaViewer/mediaViewer.scss"))
        self.assertIn("    color: #9DBB9F;", tree.read("src/scss/partials/_reactions.scss"))
        price = tree.read("src/components/chat/priceChangedInterceptor/priceChangedTooltip.module.scss")
        self.assertIn("  color: rgb(157, 187, 159);\n", price)
        self.assertIn("rgba(157, 187, 159, 0.075)", price)
        # The stories' feature icon is the story ring's sage, Everyone of a story's audience the blue identity's.
        self.assertIn("var(--avatar-color-story-unread-from), var(--avatar-color-story-unread-to)",
                      tree.read(FEATURE_ICON))
        self.assertIn("  --avatar-color-story-unread-from: #9DBB9F;", tree.read(BASE))
        self.assertIn("  &-public {\n    --gradient-colors: #7FA082, #5B7A5E;", tree.read(BASE))
        self.assertIn("  &-close {\n    --gradient-colors: #88D93A, #30B73B;", tree.read(BASE))
        self.assertIn("  --input-search-border-color: #dfe2df;", tree.read(BASE))
        # The dark theme keeps its own search border.
        self.assertIn("  --input-search-border-color: #2f2f2f;", tree.read(BASE))

        sources = {rel: tree.read(rel) for rel in tree.sources()}
        patch.verify_palette(sources)
        for rel, old, new, error in (
            (BASE, "    color: #9DBB9F!important;", "    color: #60a5e9!important;",
             "base.scss: Telegram's colour is back"),
            ("src/components/stories/viewer.tsx", "\n", "\nconst link = '#60A5E9';\n",
             "viewer.tsx: Telegram's colour '60A5E9' is still there"),
            ("src/scss/partials/_chat.scss", "\n", "\n.x { color: rgba(142, 222, 255, .5); }\n",
             "_chat.scss: Telegram's colour 'rgba(142, 222, 255' is still there"),
            ("src/components/popups/storySettings.tsx", "\n", "\nconst ring = ['#34C76F', '#3DA1FD'];\n",
             "storySettings.tsx: Telegram's colour '34C76F' is still there"),
        ):
            with self.subTest(error=error):
                self.assertIn(old, sources[rel])
                changed = dict(sources, **{rel: sources[rel].replace(old, new, 1)})
                with self.assertRaisesRegex(patch.PatchError, re.escape(error)):
                    patch.verify_palette(changed)

    def test_premium_gradient(self):
        tree, c = self.run_patch()
        g = patch.PREMIUM_GRADIENT
        base = tree.read(BASE)
        self.assertIn(f"  --premium-gradient: linear-gradient(52.62deg, {g[0]} 12.22%, {g[1]} 50.25%, {g[2]} 98.83%);",
                      base)
        self.assertIn(f"  --premium-color: {g[1]};", base)
        self.assertIn("        background-color: var(--premium-color);", tree.read("src/scss/partials/popups/_premium.scss"))
        for rel in ("src/scss/partials/_limitLine.scss", "src/components/limitLineTsx.module.scss",
                    "src/scss/partials/popups/_accountsLimit.scss", "src/scss/partials/popups/_giftPremium.scss"):
            with self.subTest(rel=rel):
                self.assertRegex(tree.read(rel), rf"{g[0]} -?[\d.]+%, {g[1]} [\d.]+%, {g[2]} [\d.]+%")
        self.assertIn(f'<stop stop-color="{g[0]}"/>\n<stop offset="0.489583" stop-color="{g[1]}"/>\n'
                      f'<stop offset="1" stop-color="{g[2]}"/>\n', tree.read(patch.LIMIT_PIN))
        # The lists of the popup: the features, the stories' features, the doubled limits.
        features = tree.read(patch.PREMIUM_FEATURES)
        self.assertIn("export const PREMIUM_FEATURES_COLORS: string[] = [\n  '#4F6E52',\n  '#527155',\n", features)
        self.assertIn("  '#7C9D7F',\n  '#7FA082'\n];\n", features)
        self.assertIn("    iconColor: '#7FA082',\n    icon: 'multistories'", features)
        self.assertIn("    iconColor: '#4F6E52',\n    icon: 'limit_link'", features)
        self.assertIn("    limitType: 'channels',\n    backgroundColor: '#7FA082'", features)
        self.assertIn("    premium: 4,\n    backgroundColor: '#4F6E52'", features)
        # The star of the popup is Pluma's.
        for rel in ("assets/img/premium-star.png", "assets/img/premium-star@2x.png"):
            self.assertEqual((self.root / "public" / rel).read_bytes(), (patch.BRAND / "web" / rel).read_bytes())
        # The badge of a live stream keeps its gradient.
        self.assertIn("#976FFF 20.35%, #E46ACE 100.03%", tree.read("src/scss/partials/_ckin.scss"))

        sources = {rel: tree.read(rel) for rel in tree.sources()}
        patch.verify_premium_gradient(tree, sources)
        for rel, old, new, error in (
            (BASE, f"  --premium-color: {g[1]};", "  --premium-color: #9275ff;",
             "base.scss: Telegram's Premium gradient is back"),
            ("src/components/popups/premium.tsx", "\n", "\nconst c = '#6B93FF';\n",
             "premium.tsx: Telegram's Premium colour '6B93FF' is still there"),
            ("src/scss/partials/popups/_stars.scss", "\n", "\n.x { color: #976fff; }\n",
             "_stars.scss: Telegram's Premium colour '976fff' is still there"),
            ("src/scss/partials/_ckin.scss", "\n", "\n.x { color: #E46ACE; }\n",
             "_ckin.scss: Telegram's Premium colour 'E46ACE' is still there"),
            (patch.PREMIUM_FEATURES, "    iconColor: '#7FA082',", "    iconColor: '#7C9D7F',",
             "featuresConfig.ts: the iconColor of const stories"),
        ):
            with self.subTest(error=error):
                self.assertIn(old, sources[rel])
                changed = dict(sources, **{rel: sources[rel].replace(old, new, 1)})
                with self.assertRaisesRegex(patch.PatchError, re.escape(error)):
                    patch.verify_premium_gradient(tree, changed)
        pin = tree.read(patch.LIMIT_PIN)
        try:
            tree.write(patch.LIMIT_PIN, pin.replace(g[2], "#DF69D1"))
            with self.assertRaisesRegex(patch.PatchError, "accounts-limit-pin-shape.svg"):
                patch.verify_premium_gradient(tree, sources)
        finally:
            tree.write(patch.LIMIT_PIN, pin)

    def test_strings(self):
        tree, c = self.run_patch()
        # Send Now of a scheduled message: the language pack's title and question, one form for one message and
        # one, plain as the server's own strings are, for several.
        send_now = tree.read(patch.SEND_NOW)
        self.assertIn("    titleLangKey: 'MessageScheduleSend',\n", send_now)
        self.assertIn("    descriptionLangArgs: [mids.length],\n", send_now)
        self.assertNotIn("title:", send_now)
        self.assertNotIn("description:", send_now)
        lang = tree.read("src/lang.ts")
        self.assertIn("  'MessageScheduleSend': 'Send Now',\n  'Pluma.Scheduled.SendNow.One': 'Send message now?',\n"
                      "  'Pluma.Scheduled.SendNow.Many': 'Send %d messages now?',\n", lang)
        self.assertIn("  'Pluma.InstantView': 'Instant View',\n", lang)
        self.assertIn("  'Pluma.Location.PermissionDenied': 'Location permission denied. Please retry later.',\n", lang)
        # Every Pluma key a patched source asks is one lang.ts or langSign.ts has.
        keys = set(re.findall(r"^  '(Pluma[\w.]+)':", lang + tree.read(patch.LANG_SIGN), re.MULTILINE))
        for rel in tree.sources():
            if rel in ("src/lang.ts", patch.LANG_SIGN):
                continue
            for key in re.findall(r"['\"](Pluma(?:Call)?\.[\w.]+)['\"]", tree.read(rel)):
                with self.subTest(rel=rel, key=key):
                    self.assertIn(key, keys)
        player = tree.read(patch.MEDIA_PLAYER)
        self.assertIn("I18n.format('Call.Fullscreen.Enter', true)", player)
        self.assertIn("I18n.format('Call.Fullscreen.Exit', true)", player)
        browser = tree.read(patch.BROWSER)
        self.assertIn("title: I18n.format('MiniApps.OpenApp', true)", browser)
        self.assertIn("I18n.format('Pluma.InstantView', true)", browser)
        self.assertIn("title={I18n.format('CallSettings.DeviceDefault', true)}", tree.read(patch.GENERAL_SETTINGS))
        group = tree.read(patch.NEW_GROUP)
        self.assertIn("encodeURIComponent(I18n.getLastRequestedLangCode() || 'en')", group)
        self.assertIn("I18n.format('Pluma.Location.PermissionDenied', true)", group)
        self.assertIn("I18n.format('Error.AnError', true)", group)

        sources = {rel: tree.read(rel) for rel in tree.sources()}
        patch.verify_strings(sources)
        for rel, old, new, error in (
            (patch.MEDIA_PLAYER, "I18n.format('Call.Fullscreen.Exit', true)", "'Exit Full Screen'",
             "index.ts: a string of the screen is English again"),
            (patch.SEND_NOW, "\n", "\n// Send message now?\n",
             "sendNow.ts: 'message now?' is English on the screen"),
            (patch.BROWSER, "\n", "\nconst tab = {title: 'Open App'};\n",
             "browser.tsx: \"'Open App'\" is English on the screen"),
            ("src/lang.ts", "  'Pluma.InstantView': 'Instant View',\n", "",
             "lang.ts: \"'Pluma.InstantView': 'Instant View',\" is not there once"),
        ):
            with self.subTest(error=error):
                self.assertIn(old, sources[rel])
                changed = dict(sources, **{rel: sources[rel].replace(old, new, 1)})
                with self.assertRaisesRegex(patch.PatchError, re.escape(error)):
                    patch.verify_strings(changed)

    def test_mention_all(self):
        tree, c = self.run_patch()
        # The right and the marker: the server's bits 31 and 30 of chatBannedRights, after Telegram's last one.
        self.assertIn('{"name":"manage_linked_peers","type":"flags.28?true"},'
                      '{"name":"mention_all_known","type":"flags.30?true"},'
                      '{"name":"mention_all","type":"flags.31?true"},{"name":"until_date","type":"int"}],'
                      '"type":"ChatBannedRights"}', tree.read("src/lib/mtproto/schema.ts"))
        # The marker goes with every chatBannedRights written, whatever built it.
        serializer = tree.read(patch.MENTION_ALL_SERIALIZER)
        marker = serializer.index("if(predicate === 'chatBannedRights') {")
        self.assertLess(marker, serializer.index("this.storeBody(obj, constructorData, field + '[' + predicate + ']');"))
        self.assertNotIn("mention_all_known", tree.read(patch.MENTION_ALL_PERMISSIONS))
        # The toggle, after pinning, on the group's defaults and a member's exceptions alike (one list of fields).
        permissions = tree.read(patch.MENTION_ALL_PERMISSIONS)
        self.assertLess(permissions.index("'pin_messages'"), permissions.index("flags: ['mention_all']"))
        self.assertIn("'mention_all', // pluma", tree.read(patch.MENTION_ALL_EDIT_CHAT))
        # The row: first, the text inserted with no user behind it, the group's own avatar.
        helper = tree.read(patch.MENTION_ALL_HELPER)
        self.assertIn("this.render(mentionAll ? [mentionAll, ...out] : out, middleware);", helper)
        self.assertIn("chatInput.insertAtCaret(MENTION_ALL + ' ', undefined, true);", helper)
        self.assertIn("return {peerId, name: I18n.format('Pluma.MentionAll.Title', true), description: MENTION_ALL};", helper)
        self.assertIn("if(message?.fwd_from?.channel_post && message.fwd_from.saved_from_msg_id) return;", helper)
        self.assertIn("pluma_mention_all_max_members", helper)
        # "@all" in a message opens nothing; the refusal of a send and of an edit has its text.
        self.assertIn("if(username.toLowerCase() === 'all') element = document.createElement('a');",
                      tree.read(patch.MENTION_ALL_RICH_TEXT))
        self.assertIn("toastNew({langPackKey: 'Pluma.MentionAll.Forbidden'});", tree.read(patch.MENTION_ALL_IM))
        self.assertIn("forbidden ? 'Pluma.MentionAll.Forbidden' : 'Error.AnError'", tree.read(patch.MENTION_ALL_INPUT))
        lang = tree.read("src/lang.ts")
        for key, english in patch.MENTION_ALL_STRINGS.items():
            self.assertIn(f"  '{key}': '{english}',\n", lang)

        sources = {rel: tree.read(rel) for rel in tree.sources()}
        patch.verify_mention_all(sources)
        for rel, old, new, error in (
            (patch.MENTION_ALL_SERIALIZER, "\n", "\n// obj.pFlags.mention_all_known: true\n",
             "the marker of \"@all\" is not on every chatBannedRights sent"),
            (patch.MENTION_ALL_PERMISSIONS, "pFlags: {}\n", "pFlags: {mention_all_known: true}\n",
             "sharedPermissions.ts: sets mention_all_known"),
            (patch.MENTION_ALL_RIGHTS, "    case 'mention_all': {\n", "    case 'mention_all_': {\n",
             "hasRights.ts: the edit of \"@all\" is not there once"),
            (patch.MENTION_ALL_HELPER, "[mentionAll, ...out]", "[...out, mentionAll]", "is not there once"),
            (patch.MENTION_ALL_HELPER, "chatInput.insertAtCaret(MENTION_ALL + ' ', undefined, true);",
             "chatInput.mentionUser(peerId, true);", "is not there once"),
            ("src/layer.d.ts", "      mention_all?: true, // pluma", "      mention_al?: true, // pluma",
             "chatBannedRights has no mention_all"),
            ("src/lang.ts", "  'Pluma.MentionAll.Exception': 'no @all',\n", "", "is not there once"),
        ):
            with self.subTest(error=error):
                self.assertIn(old, sources[rel])
                changed = dict(sources, **{rel: sources[rel].replace(old, new, 1)})
                with self.assertRaisesRegex(patch.PatchError, re.escape(error)):
                    patch.verify_mention_all(changed)

    def test_mention_all_rights(self):
        # Who may mention everyone, run in Node.js on the patched hasRights.ts.
        if not os.environ.get("CI") and not node_strips_types():
            self.skipTest("no Node.js that strips types (22.6 or later)")
        tree, _ = self.run_patch()
        rights = tree.read(patch.MENTION_ALL_RIGHTS)
        imports = re.findall(r"(?m)^import [^\n]*\n", rights)
        self.assertEqual(imports, ["import {Chat, ChatAdminRights, ChatBannedRights} from '@layer';\n",
                                   "import {ChatRights} from '@appManagers/appChatsManager';\n"])
        with tempfile.TemporaryDirectory() as d:
            ts = pathlib.Path(d) / "hasRights.ts"
            for broken in (False, True):
                text = "".join(rights.split("".join(imports), 1))
                if broken:
                    # The tests see the code: the group's own restriction left out makes them fail.
                    head, case = text.split("    case 'mention_all': {\n", 1)
                    changed = case.replace(" && !(chat as Chat.channel).default_banned_rights?.pFlags[action])", ")", 1)
                    self.assertNotEqual(changed, case)
                    text = head + "    case 'mention_all': {\n" + changed
                ts.write_text(text, encoding="utf-8")
                run = subprocess.run(["node", "--experimental-strip-types", "--no-warnings", "--test-reporter=tap",
                                      str(ROOT / "ci/mention_all_test.mjs")],
                                     env={**os.environ, "MENTION_ALL_RIGHTS": ts.as_uri()},
                                     capture_output=True, text=True)
                with self.subTest(broken=broken):
                    if broken:
                        self.assertNotEqual(run.returncode, 0, run.stdout)
                    else:
                        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                        self.assertRegex(run.stdout, r"(?m)^# pass [1-9]\d*$")
                        self.assertRegex(run.stdout, r"(?m)^# fail 0$")

    def test_transcription(self):
        tree, c = self.run_patch()
        # A voice and a round message offer their text, as upstream does.
        bubbles = tree.read(BUBBLES)
        self.assertIn(patch.TRANSCRIBE_VOICE, bubbles)
        self.assertIn(patch.TRANSCRIBE_ROUND, bubbles)
        self.assertNotIn("canTranscribeVoice: false", bubbles)
        self.assertNotIn("no transcription", bubbles)
        # A view-once one is a service line, and the chat returns with it
        # before wrapping either: the upstream change of each is refused.
        service = bubbles[bubbles.index(patch.VIEW_ONCE_RETURN):]
        for rel, old, new, error in (
            (BUBBLES, service, service.replace(patch.TRANSCRIBE_ROUND, ""), "bubbles.ts: a voice or round message has no button"),
            (BUBBLES, service, patch.TRANSCRIBE_ROUND + service.replace(patch.TRANSCRIBE_ROUND, "    if(false) {\n      wrapRoundVideoBubble({\n"),
             "bubbles.ts: a service line is wrapped as a voice or round message"),
            (BUBBLES, "&& !canSeeMessageMedia(message)", "&& false", "bubbles.ts: a view-once message is not drawn as a service line"),
            (BUBBLES, "?.ttl_seconds;\n", "?.photo && false;\n", "bubbles.ts: a view-once message is not drawn as a service line"),
            (BUBBLES, patch.VIEW_ONCE_SERVICE_SET, "      returnService = !isSelfDestructingMedia;\n",
             "bubbles.ts: a service line is not returned with as it was"),
            (patch.CAN_SEE_MEDIA, "    return false;\n  }\n\n  return true;", "    return true;\n  }\n\n  return true;",
             "canSeeMessageMedia.ts: a view-once media is not hidden"),
        ):
            with self.subTest(error=error):
                text = tree.read(rel)
                self.assertIn(old, text)
                (self.root / rel).write_text(text.replace(old, new, 1), encoding="utf-8")
                with self.assertRaisesRegex(patch.PatchError, error):
                    patch.verify(tree, c)
                (self.root / rel).write_text(text, encoding="utf-8")
        patch.verify(tree, c)

    def test_cdn_https(self):
        tree, c = self.run_patch()
        self.assertEqual(tree.read(patch.CDN_HTTPS), patch.CDN_HTTPS_TS)
        self.assertIn("const DEV_HTTP_HOST = '';\n", tree.read(patch.CDN_HTTPS))
        files = tree.read(patch.API_FILE_MANAGER)
        for s in ("import CdnHttps from '@appManagers/cdnHttps';\n",
                  "  private cdnHttps = new CdnHttps((...args: any[]) => this.log(...args));\n",
                  "      callback: () => this.cdnHttps.requestFilePart({\n",
                  "          cdn_supported: cdnSupported || undefined\n",
                  "        getHashes: (fileToken, hashesOffset) => this.apiManager.invokeApi('upload.getCdnFileHashes', {\n",
                  "    size?: number,\n",
                  "            size // pluma: for the HTTPS CDN (cdnHttps.ts)\n"):
            self.assertIn(s, files)
        # The queue and the file references stay as upstream has them.
        self.assertEqual(files.count("    const cb = () => this.invokeApiWithReference({\n"), 1)
        self.assertIn("      size: doc.size, // pluma: for the HTTPS CDN (cdnHttps.ts)\n", tree.read(patch.DOCS_MANAGER))
        self.assertIn("            params: {_: 'jsonObject', value: [{_: 'jsonObjectValue', key: 'pluma_cdn', "
                      "value: {_: 'jsonNumber', value: 1}}, ...getMusicInitParams()]},\n", tree.read(patch.NETWORKER))
        # The code of the file: no cache, no cookies, no redirect followed, the
        # response checked, the IV's counter and the hash before the bytes.
        code = patch.CDN_HTTPS_TS
        for s in ("cache: 'no-store'", "credentials: 'omit'", "redirect: 'manual'", "referrerPolicy: 'no-referrer'",
                  "headers: {'Range': `bytes=${first}-${last}`}",
                  "if(range?.trim() !== `bytes ${first}-${last}/${this.size}`) {",
                  "if(status === 403 || status === 410) {", "const MAX_REFRESHES = 3;",
                  "const FAILURES_TO_PAUSE = 3;", "const PAUSE = 10 * 60e3;",
                  "const SILENCE_TIMEOUT = 10e3;", "const REQUEST_TIMEOUT = 30e3;",
                  "{name: 'AES-CTR', counter: counter as BufferSource, length: 128}",
                  "counter[12] = (n >>> 24) & 0xFF;", "counter[15] = n & 0xFF;",
                  "subtle.digest('SHA-256', plain as BufferSource)"):
            self.assertIn(s, code)
        self.assertEqual(code.count(patch.CDN_HTTPS_DEV_HOST_LINE), 1)
        self.assertNotIn("getCdnFile'", code)
        self.assertNotIn("reuploadCdnFile'", code)

    def test_cdn_https_of_a_development_build(self):
        c = config(args={"server_url": "ws://localhost:11443/apiws", "target": "dev"})
        tree = RecordingTree(self.root, self.written)
        patch.patch(tree, c)
        patch.verify(tree, c)
        text = tree.read(patch.CDN_HTTPS)
        self.assertIn("const DEV_HTTP_HOST = 'localhost';\n", text)
        self.assertEqual(text, patch.CDN_HTTPS_TS.replace("const DEV_HTTP_HOST = '';\n", "const DEV_HTTP_HOST = 'localhost';\n"))
        self.assertIsNone(patch.cdn_https_dev_host(config()))
        self.assertEqual(patch.cdn_https_dev_host(config(args={"server_url": "ws://[::1]:11443/apiws", "target": "dev"})), "[::1]")
        # The development build's file in a server build stops it.
        server = config(args={"server_url": "ws://localhost:11443/apiws"})
        with self.assertRaisesRegex(patch.PatchError, "cdnHttps.ts: a server build takes http://"):
            patch.verify(tree, server)

    def test_cdn_https_is_verified(self):
        tree, c = self.run_patch()
        sw = patch.SERVICE_WORKER
        for rel, old, new, error in (
            (patch.CDN_HTTPS, "const DEV_HTTP_HOST = '';\n", "const DEV_HTTP_HOST = 'localhost';\n",
             "cdnHttps.ts: a server build takes http://"),
            (patch.CDN_HTTPS, "const MAX_REFRESHES = 3;", "const MAX_REFRESHES = 30;",
             "cdnHttps.ts: not the client's HTTPS CDN code"),
            (patch.API_FILE_MANAGER, "          cdn_supported: cdnSupported || undefined\n", "          cdn_supported: true\n",
             "apiFileManager.ts: the edit of the HTTPS CDN is not there"),
            (patch.DOCS_MANAGER, "      size: doc.size, // pluma: for the HTTPS CDN (cdnHttps.ts)\n", "",
             "appDocsManager.ts: the edit of the HTTPS CDN is not there"),
            (patch.NETWORKER, "            // pluma: this client takes large files", "            params: undefined,\n            // pluma: this client takes large files",
             "networker.ts: the edit of the HTTPS CDN is not there"),
            ("src/lib/appManagers/appPhotosManager.ts", "export class AppPhotosManager", "const f = {cdn_supported: true};\nexport class AppPhotosManager",
             "appPhotosManager.ts: 1 uses of cdn_supported"),
            ("src/lib/appManagers/appPhotosManager.ts", "export class AppPhotosManager",
             "const m = 'upload.reuploadCdnFile';\nexport class AppPhotosManager",
             "appPhotosManager.ts: sends a method of a CDN datacenter"),
            (sw, "      case 'ping': {\n", "      case 'o': {\n        break;\n      }\n\n      case 'ping': {\n",
             "index.service.ts: routes /o/"),
            ("index.html", "base-uri 'self'\">", "base-uri 'self'; connect-src 'self'\">",
             "index.html: the page's policy restricts connections"),
        ):
            with self.subTest(error=error):
                text = tree.read(rel)
                self.assertEqual(text.count(old), 1)
                (self.root / rel).write_text(text.replace(old, new, 1), encoding="utf-8")
                self.written.add(rel)
                with self.assertRaisesRegex(patch.PatchError, error):
                    patch.verify(tree, c)
                (self.root / rel).write_text(text, encoding="utf-8")
        patch.verify(tree, c)

    def test_cdn_https_logs_no_secret(self):
        # A log line of the HTTPS code that names the URL stops the patch,
        # even when the code is the one ci/patch.py carries.
        line = "      this.log('cdn https', this.host, status, 'offset', first);\n"
        self.assertEqual(patch.CDN_HTTPS_TS.count(line), 1)
        for bad in ("this.url", "this.fileToken", "body.length"):
            with self.subTest(bad=bad):
                self.tearDown()
                ts = patch.CDN_HTTPS_TS.replace(line, line.replace("this.host", bad))
                with mock.patch.object(patch, "CDN_HTTPS_TS", ts), \
                        self.assertRaisesRegex(patch.PatchError, "cdnHttps.ts: a log line names"):
                    self.run_patch()

    def test_cdn_https_file_is_new(self):
        self.written.add(patch.CDN_HTTPS)
        (self.root / patch.CDN_HTTPS).write_text("export default class CdnHttps {}\n")
        with self.assertRaisesRegex(patch.PatchError, "cdnHttps.ts: upstream has a file of that name"):
            self.run_patch()

    def test_paths(self):
        tree, c = self.run_patch(edges=EDGES)
        self.assertEqual(tree.read(patch.PATH_CHOICE), patch.PATH_CHOICE_TS)
        self.assertEqual(tree.read(patch.PATH_SELECTOR), patch.PATH_SELECTOR_TS)
        for rel, _, new in patch.PATH_EDITS:
            self.assertEqual(tree.read(rel).count(new), 1, rel)
        api = tree.read(patch.API_MANAGER)
        # The switcher sits in after(), before upstream's own change of URLs.
        self.assertLess(api.index("    plumaPaths.addSwitcher({\n"), api.index("    this.rootScope.addEventListener('premium_toggle'"))
        self.assertLess(api.index("  protected after() {\n"), api.index("    plumaPaths.addSwitcher({\n"))
        networker = tree.read(patch.NETWORKER)
        ping = networker[networker.index("  public sendPingDelayDisconnect = () => {\n"):]
        ping = ping[:ping.index("\n  };\n")]
        self.assertEqual(ping.count("clearTimeout(suspectTimeout);"), 2)
        self.assertIn("    const startTime = this.lastPingStartTime = Date.now();\n", ping)
        # The pure rules import nothing, so Node.js runs them as they are.
        self.assertNotRegex(patch.PATH_CHOICE_TS, r"(?m)^import ")
        # The probe: the WebSocket class of tweb's transport, obfuscated2 over the
        # abridged transport, resPQ before pluma.probe, and no URL of its own.
        code = patch.PATH_SELECTOR_TS
        for text in ("const connection: MTConnection = new (connectionClass())(1, url, '-P');",
                     "const init = await obfuscation.init(abridgedPacketCodec);",
                     "send(reqPqMulti(nonce));",
                     "send(probeRequest(nonce, down, randomize(new Uint8Array(up))));",
                     "this.current = this.page = edges.get(location.host) ?? server;"):
            self.assertEqual(code.count(text), 1, text)
        self.assertLess(code.index("if(!isResPQ(data, nonce)) {"), code.index("send(probeRequest("))
        for rel in (patch.PATH_CHOICE, patch.PATH_SELECTOR):
            self.assertNotRegex(tree.read(rel), r"wss?://")

    def test_paths_are_verified(self):
        tree, c = self.run_patch(edges=EDGES)
        for rel, old, new, error in (
            (patch.PATH_CHOICE, "const TIE_RATIO = 0.7;", "const TIE_RATIO = 0.5;", "pathChoice.ts: not the choice of paths"),
            (patch.PATH_SELECTOR, "const SUSPECT_INTERVAL = 60e3;", "const SUSPECT_INTERVAL = 6e3;",
             "pathSelector.ts: not the choice of paths"),
            (patch.NETWORKER, "      clearTimeout(suspectTimeout);\n      const transport = this.transport as TcpObfuscated;\n",
             "      const transport = this.transport as TcpObfuscated;\n",
             "networker.ts: the edit of the paths to the server is not there"),
            (patch.NETWORKER_FACTORY, "    plumaPaths.networkChanged();\n", "",
             "networkerFactory.ts: the edit of the paths to the server is not there"),
            (patch.API_MANAGER_METHODS, "  public getConfig(overwrite?: boolean) {\n",
             "  public getConfig(overwrite?: boolean) {\n    plumaPaths.suspect();\n",
             r"apiManagerMethods.ts: 1 calls plumaPaths.suspect\(…\), expected 0"),
            ("src/lib/mtproto/authorizer.ts", "export class Authorizer {",
             "const u = () => plumaPaths.url('', new Map());\nexport class Authorizer {",
             r"authorizer.ts: 1 calls plumaPaths.url\(…\), expected 0"),
        ):
            with self.subTest(error=error):
                text = tree.read(rel)
                self.assertEqual(text.count(old), 1, old)
                (self.root / rel).write_text(text.replace(old, new, 1), encoding="utf-8")
                self.written.add(rel)
                try:
                    with self.assertRaisesRegex(patch.PatchError, error):
                        patch.verify(tree, c)
                finally:
                    (self.root / rel).write_text(text, encoding="utf-8")
        patch.verify(tree, c)

    def test_paths_log_no_probe_bytes(self):
        line = "            this.log(`gate ${host(url)}: ${describe(result)}`);\n"
        self.assertEqual(patch.PATH_SELECTOR_TS.count(line), 1)
        for bad in ("nonce", "packet", "data"):
            with self.subTest(bad=bad):
                self.tearDown()
                ts = patch.PATH_SELECTOR_TS.replace(line, line.replace("${describe(result)}", "${" + bad + "}"))
                with mock.patch.object(patch, "PATH_SELECTOR_TS", ts), \
                        self.assertRaisesRegex(patch.PatchError, "pathSelector.ts: a log line names"):
                    self.run_patch()

    def test_paths_files_are_new(self):
        for rel in (patch.PATH_CHOICE, patch.PATH_SELECTOR):
            with self.subTest(rel=rel):
                self.tearDown()
                self.written.add(rel)
                (self.root / rel).write_text("export default 1;\n")
                with self.assertRaisesRegex(patch.PatchError, pathlib.PurePath(rel).name + ": upstream has a file of that name"):
                    self.run_patch()

    def test_saved_tags_file_of_upstream(self):
        self.written.add(SAVED_TAGS)
        (self.root / SAVED_TAGS).write_text("export default function savedTagsAvailable() {\n  return false;\n}\n")
        with self.assertRaisesRegex(patch.PatchError, "savedTagsAvailable.ts"):
            self.run_patch()

    def test_env_file_of_upstream(self):
        self.written.add(".env.production.local")
        (self.root / ".env.production.local").write_text("VITE_MTPROTO_HAS_HTTP=1\n")
        with self.assertRaisesRegex(patch.PatchError, r"\.env\.production\.local"):
            self.run_patch()


# --- the choice of paths in Node.js -----------------------------------------------


def run_path_choice_tests(ts):
    """Runs ci/path_choice_test.mjs against the pathChoice.ts at ts. The
    reporter is named: Node.js picks TAP or spec by itself depending on the
    version and on whether stdout is a terminal, and only TAP has the totals
    the tests read."""
    return subprocess.run(["node", "--experimental-strip-types", "--no-warnings", "--test-reporter=tap",
                           str(ROOT / "ci/path_choice_test.mjs")],
                          env={**os.environ, "PATH_CHOICE": ts.as_uri()}, capture_output=True, text=True)


@unittest.skipIf(not os.environ.get("CI") and not node_strips_types(),
                 "no Node.js that strips types (22.6 or later)")
class PathChoiceTest(unittest.TestCase):
    """The rules of the choice of paths (pathChoice.ts) run by
    ci/path_choice_test.mjs: CI installs the Node.js of upstream.env first,
    and there these tests never skip."""

    def test_rules(self):
        with tempfile.TemporaryDirectory() as d:
            ts = pathlib.Path(d) / "pathChoice.ts"
            ts.write_text(patch.PATH_CHOICE_TS, encoding="utf-8")
            run = run_path_choice_tests(ts)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertRegex(run.stdout, r"(?m)^# pass [1-9]\d*$")
        self.assertRegex(run.stdout, r"(?m)^# fail 0$")

    def test_a_broken_rule_fails(self):
        # The tests see the code: a rule changed makes them fail.
        broken = patch.PATH_CHOICE_TS.replace("const TIE_RATIO = 0.7;", "const TIE_RATIO = 1;")
        self.assertNotEqual(broken, patch.PATH_CHOICE_TS)
        with tempfile.TemporaryDirectory() as d:
            ts = pathlib.Path(d) / "pathChoice.ts"
            ts.write_text(broken, encoding="utf-8")
            run = run_path_choice_tests(ts)
        self.assertNotEqual(run.returncode, 0)


# --- the bundle ---------------------------------------------------------------


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.site = pathlib.Path(self.dir.name)
        self.record = config().record()
        url, modulus, api_hash = self.record["server_url"], self.record["modulus"], self.record["api_hash"]
        self.write("index.html", "<!DOCTYPE html><html><head><title>Pluma</title></head></html>")
        for name in check_bundle.MANIFESTS:
            self.write(name, json.dumps({"name": "Pluma", "short_name": "Pluma"}))
        self.write("index.worker-abc.js",
                   f"function Re(e){{return Le(e),`{url}`}}var k=[{{modulus:`{modulus}`,exponent:`010001`}}];"
                   f"var s={{API:{{}},layer:233}};var a={{id:10004,hash:`{api_hash}`}};"
                   "var m={multipleTransports:!1};var t=`https://t.me/`+n;"
                   # What stays with the transport off: the flags' names and the settings tab.
                   "var f=[`http`,`noMultipleTransports`];var w=b(`http`)?`http`:b(`noMultipleTransports`)?`websocket`:`auto`;"
                   "var h=u.startsWith(`http`);"
                   "var l={\"Login.Title\":`Sign in to Pluma`};"
                   "var q=`plm://login?token=`+o;"
                   f"var r={{plumaBuild:\"{BUILD_ID}\",plumaRequiredEpoch:0}};")
        self.write("index.worker-abc.js.map", json.dumps({"sourcesContent": ["// see https://web.telegram.org/a/"]}))
        self.write("assets/img/logo.png", b"\x89PNG\r\n\x1a\n\x00\x01")
        self.write("version", "2.3 (686)\n")
        self.write("pluma-version", json.dumps({"build": BUILD_ID, "epoch": 0}) + "\n")
        for rel, _ in patch.ICONS:
            self.write(rel, (patch.BRAND / "web" / rel).read_bytes())

    def tearDown(self):
        self.dir.cleanup()

    def write(self, rel, data):
        p = self.site / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            data = data.encode()
        p.write_bytes(data)

    def check(self, target="server"):
        return check_bundle.check(self.site, self.record, target)

    def test_good(self):
        self.assertEqual(self.check(), 8 + len(patch.ICONS))

    def test_edges(self):
        self.record = config(args={"edge_ws_urls": EDGES}).record()
        code = (self.site / "index.worker-abc.js").read_text()
        url = self.record["server_url"]
        with self.assertRaisesRegex(patch.PatchError, "WebSocket URLs"):
            self.check()
        self.write("index.worker-abc.js", code.replace(
            f"return Le(e),`{url}`",
            'switch(Le(e),location.host){case"a1b2.gcorecdn.com":return"wss://a1b2.gcorecdn.com/apiws";'
            f'case"ru.pluma.chat":return"wss://ru.pluma.chat/apiws"}}return`{url}`'))
        self.assertEqual(self.check(), 8 + len(patch.ICONS))
        # An edge of another build, or a WebSocket URL made from the page's host.
        for extra in ("wss://e.example.net/apiws", "wss://${location.host}/apiws"):
            with self.subTest(extra=extra):
                self.write("x.js", f"var u=`{extra}`;")
                with self.assertRaisesRegex(patch.PatchError, "WebSocket URLs"):
                    self.check()

    def test_rejects(self):
        url = self.record["server_url"]
        for rel, data in (
            ("a.js.map", json.dumps({"sourcesContent": ["{id: 1, host: '149.154.175.50', port: 80}"]})),
            ("b.js", "var u=`wss://${a}ws${d}.web.telegram.org/${p}`;"),
            ("c.js", f"var k=`{TWEB_PROD_MODULUS}`;"),
            ("d.wasm", b"\x00asm\x01\x00\x00\x00 2001:b28:f23f:f005::a "),
            ("e.js", f"var u=`{url}`,v=`wss://other.example/apiws`;"),
            ("f.js", "var m={multipleTransports:!z(`noMultipleTransports`)};"),
            ("f2.js", 'var m={multipleTransports:!(z("noMultipleTransports")||q.has("noMultipleTransports"))};'),
            ("g.js", "(m.http=z(`http`))&&(m.multipleTransports=!1);"),
            ("g2.js", "const a=m.http=z('http');"),
            ("site.webmanifest", json.dumps({"name": "Telegram Web", "short_name": "Telegram Web"})),
            ("index.html", "<title>Telegram Web</title>"),
            ("changelogs/en_2.3.md", "Lock Telegram with a passcode."),
            ("site_apple.webmanifest", "{"),
            ("assets/img/favicon.ico", b"\x00\x00\x01\x00\x01\x00"),
            (patch.SCREENSHOT[0], b"\xff\xd8\xff\xe0"),
            ("h.js", "var l={\"Login.Title\":`Sign in to Telegram`};"),
            ("i.js", "var q=`tg://login?token=`+o;"),
            # The release of another build or epoch, or none that reads.
            ("pluma-version", json.dumps({"build": "f" * 40, "epoch": 0})),
            ("pluma-version", json.dumps({"build": BUILD_ID, "epoch": 1})),
            ("pluma-version", json.dumps({"build": BUILD_ID, "epoch": 0, "extra": 1})),
            ("pluma-version", "{"),
        ):
            with self.subTest(rel=rel):
                self.tearDown()
                self.setUp()
                self.write(rel, data)
                with self.assertRaises(patch.PatchError):
                    self.check()

    def test_rejects_missing(self):
        code = (self.site / "index.worker-abc.js").read_text()
        for gone in (self.record["server_url"], self.record["modulus"], self.record["api_hash"], "layer:233",
                     "Sign in to Pluma",
                     "plm://login?token=", BUILD_ID):
            with self.subTest(gone=gone[:30]):
                self.write("index.worker-abc.js", code.replace(gone, "x"))
                with self.assertRaises(patch.PatchError):
                    self.check()
        self.write("index.worker-abc.js", code)
        (self.site / patch.ICONS[0][0]).unlink()
        with self.assertRaises(patch.PatchError):
            self.check()
        self.write(patch.ICONS[0][0], (patch.BRAND / "web" / patch.ICONS[0][0]).read_bytes())
        (self.site / "index.html").unlink()
        with self.assertRaises(patch.PatchError):
            self.check()
        self.write("index.html", "<!DOCTYPE html><html><head><title>Pluma</title></head></html>")
        (self.site / "pluma-version").unlink()
        with self.assertRaisesRegex(patch.PatchError, "pluma-version"):
            self.check()

    def test_rejects_other_target(self):
        with self.assertRaisesRegex(patch.PatchError, "server build, not dev"):
            self.check("dev")

    def test_rejects_empty(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(patch.PatchError):
            check_bundle.check(d, self.record, "server")


class BusinessTest(unittest.TestCase):
    """The Business row is outside the sale and in the search; the ads switch is gone (task 105)."""

    # The places as upstream writes them, shortened around the anchors.
    PLACES = {
        patch.SETTINGS: (patch.BUSINESS_EDITS[0][1]
                         + "          <Row clickable={() => showSendGiftPicker()}>\n          </Row>\n        </Section>\n      </Show>\n"),
        patch.PROMO_SLIDE: (patch.BUSINESS_EDITS[1][1] + "export function PromoSlide() {\n  return (\n    <div>\n"
                            + patch.BUSINESS_EDITS[2][1] + "    </div>\n  );\n}\n"),
        patch.SETTINGS_SEARCH_OPENERS: "export const WALLET_ENTRIES = new Set([\n]);\n",
    }

    def tree(self, root, files=None):
        (root / "src/lib/mtproto").mkdir(parents=True, exist_ok=True)
        (root / "src/lib/mtproto/dcConfigurator.ts").write_text("")
        for rel, text in (files or self.PLACES).items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        return patch.Tree(root)

    def sources(self, tree):
        return {rel: tree.read(rel) for rel in self.PLACES}

    def test_search_lists_the_row(self):
        self.assertNotIn("TelegramBusiness", patch.SETTINGS_SEARCH_SALE_ROWS)

    def test_patch_and_check(self):
        with tempfile.TemporaryDirectory() as d:
            tree = self.tree(pathlib.Path(d))
            with self.assertRaisesRegex(patch.PatchError, "the Business edit of task 105 is not there"):
                patch.verify_business(self.sources(tree))
            patch.business(tree)
            patch.verify_business(self.sources(tree))
            settings = tree.read(patch.SETTINGS)
            self.assertLess(settings.index("showBusinessPopup()"), settings.index("<Show when={!premiumBlocked()}>"))
            self.assertLess(settings.index("<Show when={!premiumBlocked()}>"), settings.index("showPremiumPopup()"))
            self.assertEqual(settings.count("<Section>"), settings.count("</Section>"))
            self.assertNotIn("SponsoredToggle", tree.read(patch.PROMO_SLIDE))
            # A second run finds no upstream text.
            with self.assertRaises(patch.PatchError):
                patch.business(tree)

    def test_upstream_changed(self):
        for i, (rel, old, _) in enumerate(patch.BUSINESS_EDITS):
            files = dict(self.PLACES)
            files[rel] = files[rel].replace(old, old[:-2] + "~" + old[-1])
            with self.subTest(edit=i), tempfile.TemporaryDirectory() as d:
                tree = self.tree(pathlib.Path(d), files)
                with self.assertRaisesRegex(patch.PatchError, "0 occurrences"):
                    patch.business(tree)

    def test_check(self):
        with tempfile.TemporaryDirectory() as d:
            tree = self.tree(pathlib.Path(d))
            patch.business(tree)
            patched = self.sources(tree)
            # Each edit taken back.
            for rel, old, new in patch.BUSINESS_EDITS:
                sources = dict(patched)
                sources[rel] = (sources[rel].replace(new, old, 1) if new
                                else old + sources[rel])
                with self.subTest(edit=old[:40]), self.assertRaisesRegex(patch.PatchError, "is not there"):
                    patch.verify_business(sources)
            # The row back inside the sale, or listed twice.
            for settings in (patched[patch.SETTINGS].replace("      {/* pluma:", "      <Show when={!premiumBlocked()}>\n      {/* pluma:", 1),
                             patched[patch.SETTINGS] + patch.BUSINESS_ROW):
                sources = dict(patched, **{patch.SETTINGS: settings})
                with self.assertRaisesRegex(patch.PatchError, "is not outside the sale"):
                    patch.verify_business(sources)
            # The search drops it again, as task 074 did.
            sources = dict(patched)
            sources[patch.SETTINGS_SEARCH_OPENERS] += "  'AppSettingsTab:TelegramBusiness',\n"
            with self.assertRaisesRegex(patch.PatchError, "the search drops the Business row"):
                patch.verify_business(sources)
            # The switch used somewhere else in the slide.
            sources = dict(patched)
            sources[patch.PROMO_SLIDE] += "<SponsoredToggle managers={managers} />\n"
            with self.assertRaisesRegex(patch.PatchError, "the ads switch is still there"):
                patch.verify_business(sources)
            patch.verify_business(patched)


class PremiumForEveryoneTest(unittest.TestCase):
    # The upstream files, made of the texts the edits expect.
    def tree(self, root, edits=patch.PREMIUM_FOR_EVERYONE_EDITS):
        (root / "src/lib/mtproto").mkdir(parents=True, exist_ok=True)
        (root / "src/lib/mtproto/dcConfigurator.ts").write_text("")
        files = {}
        for edit in edits:
            rel, old = edit[0], edit[1]
            count = edit[3] if len(edit) > 3 else 1
            files[rel] = files.get(rel, "") + (old + "x\n") * count
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        return patch.Tree(root)

    def test_applies(self):
        with tempfile.TemporaryDirectory() as d:
            tree = self.tree(pathlib.Path(d))
            with self.assertRaisesRegex(patch.PatchError, "the edit of task 071 is not there"):
                patch.verify_premium_for_everyone(tree)
            patch.premium_for_everyone(tree)
            patch.verify_premium_for_everyone(tree)
            # A second run is refused: nothing is left to edit.
            with self.assertRaises(patch.PatchError):
                patch.premium_for_everyone(tree)

    def test_upstream_changed(self):
        for i, edit in enumerate(patch.PREMIUM_FOR_EVERYONE_EDITS):
            changed = edit[1][:-2] + "~" + edit[1][-1]
            edits = [e if j != i else (edit[0], changed) + tuple(edit[2:]) for j, e in enumerate(patch.PREMIUM_FOR_EVERYONE_EDITS)]
            with self.subTest(edit=i), tempfile.TemporaryDirectory() as d:
                tree = self.tree(pathlib.Path(d), edits)
                with self.assertRaisesRegex(patch.PatchError, "occurrences"):
                    patch.premium_for_everyone(tree)

    def test_check(self):
        with tempfile.TemporaryDirectory() as d:
            tree = self.tree(pathlib.Path(d))
            patch.premium_for_everyone(tree)
            for edit in patch.PREMIUM_FOR_EVERYONE_EDITS:
                rel, old, new = edit[0], edit[1], edit[2]
                patched = tree.read(rel)
                tree.write(rel, patched.replace(new, old))
                with self.subTest(file=rel), self.assertRaisesRegex(patch.PatchError, "the edit of task 071 is not there"):
                    patch.verify_premium_for_everyone(tree)
                tree.write(rel, patched)
            patch.verify_premium_for_everyone(tree)


class NoAiEditorTest(unittest.TestCase):
    # The upstream files, made of the texts the edits expect, with the
    # context's maker and the button's makers where upstream has them.
    def tree(self, root, edits=patch.NO_AI_EDITOR_EDITS):
        (root / "src/lib/mtproto").mkdir(parents=True, exist_ok=True)
        (root / "src/lib/mtproto/dcConfigurator.ts").write_text("")
        files = {patch.AI_CHAT_INPUT: "  public getAiEditorContext() {return createAiEditorContext(this);}\n",
                 "src/components/chat/inputState/createAiEditorContext.ts":
                     "export default function createAiEditorContext(input: ChatInput) {}\n"}
        for rel in patch.AI_BUTTON_USES:
            files[rel] = "<AiEditorButton />\n" if rel.endswith("inputFieldMessage.tsx") else "useAiEditorButton({});\n"
        for rel, old, _ in edits:
            files[rel] = files.get(rel, "") + old + "x\n"
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        return patch.Tree(root)

    def sources(self, tree):
        return {rel: tree.read(rel) for rel in tree.sources()}

    def test_applies(self):
        with tempfile.TemporaryDirectory() as d:
            tree = self.tree(pathlib.Path(d))
            with self.assertRaisesRegex(patch.PatchError, "the AI editor is offered again"):
                patch.verify_no_ai_editor(self.sources(tree))
            patch.no_ai_editor(tree)
            patch.verify_no_ai_editor(self.sources(tree))
            with self.assertRaises(patch.PatchError):
                patch.no_ai_editor(tree)

    def test_no_field_gets_the_context(self):
        with tempfile.TemporaryDirectory() as d:
            tree = self.tree(pathlib.Path(d))
            patch.no_ai_editor(tree)
            self.assertNotIn(".getAiEditorContext(", tree.read(patch.AI_CHAT_INPUT))
            self.assertNotIn("getAiEditorContext", tree.read(patch.AI_NEW_MEDIA))
            self.assertIn("const aiAvailable = false;", tree.read(patch.AI_MARKUP_TOOLTIP))

    def test_upstream_changed(self):
        for i, edit in enumerate(patch.NO_AI_EDITOR_EDITS):
            changed = edit[1][:-2] + "~" + edit[1][-1]
            edits = [e if j != i else (edit[0], changed) + tuple(edit[2:]) for j, e in enumerate(patch.NO_AI_EDITOR_EDITS)]
            with self.subTest(edit=i), tempfile.TemporaryDirectory() as d:
                tree = self.tree(pathlib.Path(d), edits)
                with self.assertRaisesRegex(patch.PatchError, "occurrences"):
                    patch.no_ai_editor(tree)

    def test_check(self):
        with tempfile.TemporaryDirectory() as d:
            tree = self.tree(pathlib.Path(d))
            patch.no_ai_editor(tree)
            for i, (rel, old, new) in enumerate(patch.NO_AI_EDITOR_EDITS):
                patched = tree.read(rel)
                tree.write(rel, patched.replace(new, old))
                with self.subTest(edit=i), self.assertRaisesRegex(patch.PatchError, "the AI editor is offered again"):
                    patch.verify_no_ai_editor(self.sources(tree))
                tree.write(rel, patched)
            patch.verify_no_ai_editor(self.sources(tree))

    def test_another_way_in(self):
        # A field handed the context, or a button made somewhere else; a
        # mention in a comment is not one.
        cases = (
            ("src/components/stories/input.ts", "      ai: chat.input.getAiEditorContext(),\n", "uses of the AI editor's context"),
            ("src/components/popups/other.tsx", "const ai = createAiEditorContext(input);\n", "uses of the AI editor's context"),
            ("src/components/popups/other.tsx", "<AiEditorButton context={ai} />\n", "AI editor buttons"),
            (patch.AI_NEW_MEDIA, "useAiEditorButton({});\n", "AI editor buttons"),
        )
        for rel, added, message in cases:
            with self.subTest(file=rel, added=added), tempfile.TemporaryDirectory() as d:
                tree = self.tree(pathlib.Path(d))
                patch.no_ai_editor(tree)
                path = pathlib.Path(d) / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                tree.write(rel, (tree.read(rel) if path.exists() else "") + added)
                with self.assertRaisesRegex(patch.PatchError, message):
                    patch.verify_no_ai_editor(self.sources(tree))
        with tempfile.TemporaryDirectory() as d:
            tree = self.tree(pathlib.Path(d))
            patch.no_ai_editor(tree)
            tree.write(patch.AI_NEW_MEDIA, tree.read(patch.AI_NEW_MEDIA) + "// ai: chat.input.getAiEditorContext()\n")
            patch.verify_no_ai_editor(self.sources(tree))



class MusicTest(unittest.TestCase):
    LANG = "const lang = {\n  'Animations': 'Animations',\n\n  'Apply': 'Apply'\n};\n\nexport default lang;\n"
    TSCONFIG = ('{\n  "compilerOptions": {\n    "noEmit": true, /* Do not emit */\n    // "outDir": "x",\n  },\n'
                '  "exclude": [\n    "node_modules",\n    "src/vendor/**/*.js",\n  ]\n}\n')
    KEYS = {"android": "PlumaMusicTitle", "ios": "Pluma.Music.Title", "macos": "Pluma.Music.Title",
            "tdesktop": "lng_pluma_music_title", "webk": "Pluma.Music.Title"}

    def tree(self, root, tsconfig=TSCONFIG):
        (root / "src/lib/mtproto").mkdir(parents=True, exist_ok=True)
        (root / "src/lib/mtproto/dcConfigurator.ts").write_text("")
        (root / patch.MUSIC_LANG).write_text(self.LANG)
        (root / patch.MUSIC_TSCONFIG).write_text(tsconfig)
        return patch.Tree(root)

    def catalog(self, root, files, entries=()):
        """A catalog of its own in root/music, which the patch then takes."""
        base = root / "music"
        for rel, text in files.items():
            (base / "web" / rel).parent.mkdir(parents=True, exist_ok=True)
            (base / "web" / rel).write_text(text)
        (base / "strings.json").write_text(json.dumps({"strings": list(entries)}))
        return mock.patch.object(patch.music_catalog, "CATALOG", base)

    def run_patch(self, tree):
        patch.music(tree)
        patch.verify_music(tree, {patch.MUSIC_LANG: tree.read(patch.MUSIC_LANG)})

    def test_repository_catalog(self):
        with tempfile.TemporaryDirectory() as d:
            tree = self.tree(pathlib.Path(d))
            self.run_patch(tree)
            self.assertEqual(tree.read(f"{patch.MUSIC_DIR}/index.ts"), (ROOT / "music/web/index.ts").read_text())
            self.assertIn("  // pluma: the Music section (ADR 0077 of the server)\n  'Pluma.Music.Title': 'Music',\n",
                          tree.read(patch.MUSIC_LANG))
            # A second run finds the directory there.
            with self.assertRaisesRegex(patch.PatchError, "already there"):
                patch.music(tree)

    def test_strings(self):
        entries = [{"keys": self.KEYS, "text": {"en": "Music", "ru": "Музыка"}},
                   {"keys": {"android": "PlumaMusicEmpty", "ios": "Pluma.Music.Empty", "macos": "Pluma.Music.Empty",
                             "tdesktop": "lng_pluma_music_empty", "webk": "Pluma.Music.Empty"},
                    "text": {"en": "Nothing here. Don't worry"}}]
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            tree = self.tree(root / "tree")
            with self.catalog(root, {"index.ts": "export const KEY = 'Pluma.Music.Title';\n"}, entries):
                self.run_patch(tree)
                lang = tree.read(patch.MUSIC_LANG)
                self.assertIn("  'Animations': 'Animations',\n\n  // pluma: the Music section (ADR 0077 of the server)\n"
                              "  'Pluma.Music.Title': 'Music',\n  'Pluma.Music.Empty': 'Nothing here. Don\\'t worry',\n"
                              "\n  'Apply': 'Apply'\n};\n", lang)
                tree.write(patch.MUSIC_LANG, lang.replace("'Music'", "'Songs'"))
                with self.assertRaisesRegex(patch.PatchError, "Pluma.Music.Title is not there once"):
                    patch.verify_music(tree, {patch.MUSIC_LANG: tree.read(patch.MUSIC_LANG)})
            # A key upstream already has.
            tree = self.tree(root / "again")
            tree.write(patch.MUSIC_LANG, self.LANG.replace("'Animations',", "'Animations',\n  'Pluma.Music.Title': 'x',"))
            with self.catalog(root, {"index.ts": "export {};\n"}, entries[:1]):
                with self.assertRaisesRegex(patch.PatchError, "occurrences of \"  'Pluma.Music.Title': \""):
                    patch.music(tree)

    def test_foreign_address(self):
        cases = (("export const COVER = 'https://i.ytimg.com/vi/x/hq.jpg';\n", "https://i.ytimg.com"),
                 ("export const HOST = 'music.youtube.com';\n", "music.youtube.com"),
                 ("export const IP = '203.0.113.7';\n", "203.0.113.7"),
                 ("// from https://example.org/page\nexport {};\n", "https://example.org"))
        for text, what in cases:
            with self.subTest(what=what), tempfile.TemporaryDirectory() as d:
                root = pathlib.Path(d)
                tree = self.tree(root / "tree")
                with self.catalog(root, {"index.ts": "export {};\n", "cover.tsx": text}):
                    with self.assertRaisesRegex(patch.PatchError, f"music/web/cover.tsx:\\d+: '{re.escape(what)}' is not an "
                                                                  "address of Pluma"):
                        patch.music(tree)

    def test_tree_checked_again(self):
        with tempfile.TemporaryDirectory() as d:
            tree = self.tree(pathlib.Path(d))
            patch.music(tree)
            sources = {patch.MUSIC_LANG: tree.read(patch.MUSIC_LANG)}
            tree.write(f"{patch.MUSIC_DIR}/index.ts", "export const U = 'https://example.org';\n")
            with self.assertRaisesRegex(patch.PatchError, "not the file of music/web"):
                patch.verify_music(tree, sources)
            tree.write(f"{patch.MUSIC_DIR}/index.ts", (ROOT / "music/web/index.ts").read_text())
            tree.write(f"{patch.MUSIC_DIR}/extra.ts", "export {};\n")
            with self.assertRaisesRegex(patch.PatchError, "holds"):
                patch.verify_music(tree, sources)

    def test_typecheck_reads_the_catalog(self):
        for tsconfig, what in ((self.TSCONFIG.replace('  "exclude"', '  "include": ["src/index.ts"],\n  "exclude"'),
                                "names 'include'"),
                               (self.TSCONFIG.replace('"node_modules",', '"node_modules", "src/components",'),
                                "excludes"),
                               (self.TSCONFIG.replace('"node_modules",', '"node_modules", "src/**/plumaMusic",'),
                                "excludes"),
                               (self.TSCONFIG.replace('"noEmit": true', '"noEmit": false'), "emits")):
            with self.subTest(what=what), tempfile.TemporaryDirectory() as d:
                tree = self.tree(pathlib.Path(d), tsconfig)
                patch.music(tree)
                with self.assertRaisesRegex(patch.PatchError, what):
                    patch.verify_music(tree, {patch.MUSIC_LANG: tree.read(patch.MUSIC_LANG)})


class MusicSchemaTest(unittest.TestCase):
    """The Music section's schema (task 143 of the server repository) without the upstream:
    music/pluma_own.tl, its TypeScript and the capability of music/web/schema.ts."""

    def test_ids(self):
        # The kept copy is the server's: each id is the CRC32 of its line without the flags that take
        # no bytes, and every line is under the capability "music".
        text = patch.MUSIC_SCHEMA.read_text(encoding="utf-8")
        constructors, methods = patch.music_schema_lines()
        self.assertEqual((len(constructors), len(methods)), (52, 34))
        for name, number, fields, result in constructors + methods:
            with self.subTest(name=name):
                line = name + "".join(f" {n}:{t}" for n, t in fields if not re.fullmatch(r"flags\.\d+\?true", t)) + f" = {result}"
                line = line.replace("<", " ").replace(">", " ").replace("  ", " ").strip()
                self.assertEqual(f"{number:08x}", f"{zlib.crc32(line.encode()):08x}")
        self.assertEqual(len({number for _, number, _, _ in constructors + methods}), 86)
        self.assertEqual(re.findall(r"(?m)^// capability: (.+)$", text), ["music 1", "music 2", "music 3", "music 4"])
        self.assertLess(text.index("// capability: music 1"), text.index("\nplumaMusicTrack#"))
        for broken in ("plumaMusicTrack#c19f933 id:long = PlumaMusicTrack;\n---functions---\n", "x#00000001 = X\n", "x#00000001 = X;\n"):
            with self.subTest(broken=broken), self.assertRaisesRegex(patch.PatchError, "music/pluma_own.tl"):
                patch.music_schema_lines(broken)

    def test_typescript(self):
        lines = {name: fields for name, _, fields, _ in sum(patch.music_schema_lines(), [])}
        self.assertEqual(patch._ts_constructor("messageMediaPlumaTrack", lines["messageMediaPlumaTrack"]),
                         "  export type messageMediaPlumaTrack = {\n    _: 'messageMediaPlumaTrack',\n    flags?: number,\n"
                         "    track: PlumaMusicTrack,\n    start_ts?: number\n  };")
        self.assertIn("    pFlags: Partial<{\n      synced?: true,\n    }>,\n    lines: Array<PlumaMusicLyricsLine>\n",
                      patch._ts_constructor("plumaMusic.lyrics", lines["plumaMusic.lyrics"]))
        self.assertEqual(patch._ts_type("Vector<long>"), "Array<string | number>")
        self.assertEqual(patch._ts_type("plumaMusic.Home"), "PlumaMusicHome")
        with self.assertRaisesRegex(patch.PatchError, "no TypeScript type"):
            patch._ts_type("int128")

    def test_capability_is_gated(self):
        # The build declares the section; 0 is a build that declares nothing.
        source = (ROOT / "music/web/schema.ts").read_text(encoding="utf-8")
        self.assertEqual(patch.music_capability(source), 4)
        none = source.replace("MUSIC_CAPABILITY: number = 4;", "MUSIC_CAPABILITY: number = 0;")
        self.assertEqual(patch.music_capability(none), 0)
        with self.assertRaisesRegex(patch.PatchError, "MUSIC_CAPABILITY 5, music/pluma_own.tl has"):
            patch.music_capability(source.replace("MUSIC_CAPABILITY: number = 4;", "MUSIC_CAPABILITY: number = 5;"))
        with self.assertRaisesRegex(patch.PatchError, "0 definitions"):
            patch.music_capability("")
        if not os.environ.get("CI") and not node_strips_types():
            self.skipTest("no Node.js that strips types (22.6 or later)")
        for text, params in ((none, []), (source, [{"_": "jsonObjectValue", "key": "pluma_music",
                                                      "value": {"_": "jsonNumber", "value": 4}}])):
            with self.subTest(params=params), tempfile.TemporaryDirectory() as d:
                ts = pathlib.Path(d) / "schema.ts"
                ts.write_text(text, encoding="utf-8")
                run = subprocess.run(["node", "--experimental-strip-types", "--no-warnings", "--input-type=module", "-e",
                                      f"import({json.dumps(ts.as_uri())}).then((m) => console.log(JSON.stringify(m.getMusicInitParams())))"],
                                     capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(json.loads(run.stdout), params)


if __name__ == "__main__":
    unittest.main()
