#!/usr/bin/env python3
"""Turns a checkout of morethanwords/tweb (Telegram Web K) into the Pluma web client.

Every change is an exact edit: the text it replaces must occur the expected
number of times, or the whole run fails. An upstream update that moves any
of these places stops the build here instead of producing a client that
talks to Telegram or does not sign in. After the edits the result is checked
again (no Telegram server address or key is left in the sources), and
ci/check_bundle.py checks the built bundle the same way.

Standard library only, so the CI and a developer machine run it as is.
"""

import argparse
import base64
import fnmatch
import hashlib
import ipaddress
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import music as music_catalog  # noqa: E402

# Telegram's networks (https://core.telegram.org/resources/cidr.txt): the
# datacenter addresses tweb carries for its HTTP transport, and any other a
# future version could add.
TELEGRAM_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22",
    "149.154.160.0/20",
    "2001:b28:f23d::/48", "2001:b28:f23f::/48", "2001:67c:4e8::/48",
))

# What else marks a client that talks to Telegram, by kind (matched in any
# case):
TELEGRAM_TRACES = {
    # Telegram's server keys as tweb carries them (rsaKeysManager.ts: the
    # production and test keys, older production keys in a comment), as
    # hex moduli and PEM, and the fingerprints of the production and test keys.
    "server key": (
        "e8bb3305c0b52c6cf2afdf7637313489", "c8c11d635691fac091dd9489aedced29",
        "c150023e2f70db7985ded064759cfecf", "aeec36c8ffc109cb099624685b978154",
        "bdf2c77d81f6afd47bd30f29ac76e55a", "b3f762b739be98f343eb1921cf0148cf",
        "be6a71558ee577ff03023cfa17aab4e6",
        "MIIBCgKCAQEA6LszBcC1LGzyr992NzE0ieY+BSaO", "MIIBCgKCAQEAyMEdY1aR+sCR3ZSJrtztKTKqigvO",
        "MIIBCgKCAQEBadMIUYSKhyznMh+Pg+OxTLyDZrWE",
        "d09d1d85de64fd85", "b25898df208d2603",
    ),
    # The MTProto endpoints of Telegram's web clients (kws1.web.telegram.org,
    # pluto.web.telegram.org, ...) and the t.me session sync.
    "endpoint": (".web.telegram.org", "_websync_"),
    # The credentials of Telegram's own deployments: the api_hash tweb uses
    # on web.telegram.org, its web push key and GCM sender id.
    "credential": (
        "8da85b0d5bfe62527e5b244c209159c3",
        "BHEbKOXt-GD8MCTTYiAYT3I5R4MB0epIE7Tbbymj1uR0xJRE_7m27eXTVAC_P19TeZnO9413lRz-0oZ87JRPKPM",
        "122867383838",
    ),
}

_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)")
_IPV6 = re.compile(r"2001:0?b28:f23[df]:|2001:0?67c:0?4e8:", re.IGNORECASE)

# The build-time flags of tweb's MTProto transports (import.meta.env). The
# patch sets the first group; the second picks where MTProto runs (shared
# worker, service worker) and stays as upstream sets it.
TRANSPORT_FLAGS = {
    "VITE_MTPROTO_HAS_WS": "1",
    "VITE_MTPROTO_HAS_HTTP": "",
    "VITE_MTPROTO_HTTP": "",
    "VITE_MTPROTO_HTTP_UPLOAD": "",
    "VITE_MTPROTO_AUTO": "",
}
UPSTREAM_FLAGS = ("VITE_MTPROTO_WORKER", "VITE_MTPROTO_SW")

# What the patch leaves in the checkout for ci/check_bundle.py.
RECORD = ".pluma-patch.json"

# Pluma's icons and logos: the SVGs of the brand kit (brand/src) and what
# brand/render.sh renders from them (brand/web, at the paths of public/).
BRAND = pathlib.Path(__file__).resolve().parent.parent / "brand"


# The home datacenter: an account's state is kept under its auth key.
BASE_DC = "src/lib/accounts/authKeyFingerprint.ts"


class PatchError(Exception):
    pass


def telegram_traces(text):
    """Returns (kind, what) for every trace of Telegram's servers in text."""
    found = []
    for m in _IPV4.finditer(text):
        try:
            addr = ipaddress.ip_address(m.group())
        except ValueError:
            continue
        if any(addr in net for net in TELEGRAM_NETWORKS):
            found.append(("address", m.group()))
    found += [("address", m.group()) for m in _IPV6.finditer(text)]
    lower = text.lower()
    found += [(kind, s) for kind, needles in TELEGRAM_TRACES.items() for s in needles if s.lower() in lower]
    return found


# --- RSA key -----------------------------------------------------------------


def _der_read(data, pos, tag):
    if data[pos] != tag:
        raise PatchError(f"RSA key: DER tag {data[pos]:#x} at {pos}, expected {tag:#x}")
    pos += 1
    length = data[pos]
    pos += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > len(data):
        raise PatchError("RSA key: truncated DER")
    return data[pos:pos + length], pos + length


def parse_pkcs1_public_key(pem):
    """Returns (n, e) as big-endian bytes without leading zeros."""
    lines = [l.strip() for l in pem.strip().splitlines()]
    if not lines or lines[0] != "-----BEGIN RSA PUBLIC KEY-----" or lines[-1] != "-----END RSA PUBLIC KEY-----":
        raise PatchError("RSA key: expected a PKCS#1 PEM (BEGIN RSA PUBLIC KEY)")
    try:
        der = base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError:
        raise PatchError("RSA key: the PEM body is not base64")
    try:
        seq, end = _der_read(der, 0, 0x30)
        if end != len(der):
            raise PatchError("RSA key: trailing data after the key")
        n, pos = _der_read(seq, 0, 0x02)
        e, pos = _der_read(seq, pos, 0x02)
    except IndexError:
        raise PatchError("RSA key: truncated DER")
    if pos != len(seq):
        raise PatchError("RSA key: unexpected fields in the key")
    return n.lstrip(b"\0"), e.lstrip(b"\0")


def _tl_bytes(b):
    if len(b) < 254:
        out = bytes([len(b)]) + b
    else:
        out = b"\xfe" + len(b).to_bytes(3, "little") + b
    return out + b"\0" * (-len(out) % 4)


def key_fingerprint(n, e):
    """MTProto fingerprint: the low 64 bits of SHA1 over the TL-serialized
    modulus and exponent (tweb computes it the same way from the hex)."""
    digest = hashlib.sha1(_tl_bytes(n) + _tl_bytes(e)).digest()
    return int.from_bytes(digest[-8:], "little")


# --- server URL --------------------------------------------------------------

_HOST_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
_LOOPBACK = ("localhost", "127.0.0.1", "[::1]")


def parse_server_url(url):
    """The WebSocket URL of the server's MTProto gateway. wss:// for a real
    server; ws:// only on the machine of the browser: a page served over
    https may not open ws://, and a page served over http from elsewhere is
    no secure context (no service worker, no Web Crypto)."""
    m = re.fullmatch(r"(wss?)://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?(/[A-Za-z0-9._~/-]*)", url)
    if not m:
        raise PatchError(f"server URL {url!r}: expected wss://<host>[:<port>]/<path>, e.g. wss://pluma.chat/apiws")
    scheme, host, port, path = m.groups()
    host = host.lower()
    if host.startswith("["):
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            raise PatchError(f"server URL {url!r}: {host} is not an IPv6 address")
    elif re.fullmatch(r"[\d.]+", host):
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            raise PatchError(f"server URL {url!r}: {host} is not an IPv4 address")
    elif len(host) > 253 or not all(_HOST_LABEL.fullmatch(l) for l in host.split(".")):
        raise PatchError(f"server URL {url!r}: {host} is not a host name")
    if port is not None and not 0 < int(port) < 65536:
        raise PatchError(f"server URL {url!r}: {port} is not a port")
    if scheme == "ws" and host not in _LOOPBACK:
        raise PatchError(f"server URL {url!r}: ws:// is for a server on this machine only (localhost); "
                         "a real server needs wss://")
    return f"{scheme}://{host}{':' + port if port else ''}{path}"


# --- edges ---------------------------------------------------------------------

# The most edges a build carries.
EDGE_LIMIT = 4
# Telegram's own domains: no edge of the Pluma server is on one.
_TELEGRAM_DOMAINS = ("telegram.org", "telegram.me", "telegram.dog", "t.me", "telegra.ph", "telesco.pe", "tg.dev")


def parse_edge_ws_urls(value, server_url):
    """The WebSocket URLs of the server's edges (ADR 0072 of the server
    repository): a CDN or another host that carries the gateway's MTProto
    over WebSocket and serves this site too. A comma-separated list of 0 to
    EDGE_LIMIT, each wss://<host name>/apiws on port 443, as the edges'
    contract fixes it; empty means no edge. Returns the URLs in order."""
    if not value.strip():
        return []
    server_host = re.match(r"wss?://([^/]+)", server_url).group(1)
    urls = []
    for item in value.split(","):
        url = item.strip()
        m = re.fullmatch(r"wss://([A-Za-z0-9.-]+)/apiws", url)
        if not m:
            raise PatchError(f"edge URL {url!r}: expected wss://<host name>/apiws, e.g. wss://ru.pluma.chat/apiws")
        host = m.group(1).lower()
        if re.fullmatch(r"[\d.]+", host) or "." not in host:
            raise PatchError(f"edge URL {url!r}: the host must be a domain name, which the edge's certificate names")
        if len(host) > 253 or not all(_HOST_LABEL.fullmatch(l) for l in host.split(".")):
            raise PatchError(f"edge URL {url!r}: {host} is not a host name")
        if any(host == d or host.endswith("." + d) for d in _TELEGRAM_DOMAINS) or telegram_traces(host):
            raise PatchError(f"edge URL {url!r}: {host} is Telegram's")
        if host == server_host:
            raise PatchError(f"edge URL {url!r}: {host} is the server's own host, not an edge")
        url = f"wss://{host}/apiws"
        if url in urls:
            raise PatchError(f"edge URL {url!r}: listed twice")
        urls.append(url)
    if len(urls) > EDGE_LIMIT:
        raise PatchError(f"edge URLs: {len(urls)}, at most {EDGE_LIMIT}")
    return urls


def edge_host(url):
    """The host of an edge URL parse_edge_ws_urls returned."""
    return url[len("wss://"):-len("/apiws")]


# --- Node.js engines -----------------------------------------------------------


def _version(s, what):
    m = re.fullmatch(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", s)
    if not m:
        raise PatchError(f"{what}: {s!r} is not a version")
    return tuple(int(x or 0) for x in m.groups())


def node_satisfies(version, spec):
    """Whether a Node.js version satisfies a package.json engines range:
    alternatives joined by ||, each a list of comparators (^, ~, >=, >, <=,
    <, = or a bare version)."""
    v = _version(version, "NODE_VERSION")
    alternatives = []
    for alternative in spec.split("||"):
        comparators = []
        for c in alternative.split():
            m = re.fullmatch(r"(\^|~|>=|>|<=|<|=)?(v?[\d.]+)", c)
            if not m:
                raise PatchError(f"engines.node {spec!r}: cannot read {c!r}; check NODE_VERSION by hand")
            comparators.append((m.group(1) or "=", _version(m.group(2), f"engines.node {spec!r}")))
        if not comparators:
            raise PatchError(f"engines.node {spec!r}: an empty alternative")
        alternatives.append(comparators)

    def holds(op, base):
        if op == "^":
            return base <= v < (base[0] + 1, 0, 0)
        if op == "~":
            return base <= v < (base[0], base[1] + 1, 0)
        return {">=": v >= base, ">": v > base, "<=": v <= base, "<": v < base, "=": v == base}[op]

    return any(all(holds(op, base) for op, base in comparators) for comparators in alternatives)


# --- edits -------------------------------------------------------------------


class Tree:
    def __init__(self, root):
        self.root = pathlib.Path(root)
        if not (self.root / "src/lib/mtproto/dcConfigurator.ts").is_file():
            raise PatchError(f"{root}: not a morethanwords/tweb checkout")

    def read(self, rel):
        return (self.root / rel).read_text(encoding="utf-8")

    def write(self, rel, text):
        (self.root / rel).write_text(text, encoding="utf-8")

    def replace(self, rel, old, new, count=1):
        text = self.read(rel)
        found = text.count(old)
        if found != count:
            raise PatchError(f"{rel}: {found} occurrences of {old!r}, expected {count}")
        self.write(rel, text.replace(old, new))

    def sub(self, rel, pattern, repl, count=1, flags=0):
        text = self.read(rel)
        out, found = re.subn(pattern, repl, text, flags=flags)
        if found != count:
            raise PatchError(f"{rel}: {found} matches of /{pattern}/, expected {count}")
        self.write(rel, out)

    def replace_body(self, rel, head, tail, body, must_contain=()):
        """Replaces what lies between head and the first tail after it."""
        text = self.read(rel)
        if text.count(head) != 1:
            raise PatchError(f"{rel}: {text.count(head)} occurrences of {head!r}, expected 1")
        start = text.index(head) + len(head)
        end = text.find(tail, start)
        if end < 0:
            raise PatchError(f"{rel}: no {tail!r} after {head!r}")
        for s in must_contain:
            if s not in text[start:end]:
                raise PatchError(f"{rel}: the replaced block has no {s!r}; upstream changed it")
        self.write(rel, text[:start] + body + text[end:])

    def replace_block(self, rel, head, tail, block, must_contain=()):
        """Replaces head, the first tail after it and what lies between."""
        text = self.read(rel)
        if text.count(head) != 1:
            raise PatchError(f"{rel}: {text.count(head)} occurrences of {head!r}, expected 1")
        start = text.index(head)
        end = text.find(tail, start + len(head))
        if end < 0:
            raise PatchError(f"{rel}: no {tail!r} after {head!r}")
        for s in must_contain:
            if s not in text[start:end]:
                raise PatchError(f"{rel}: the replaced block has no {s!r}; upstream changed it")
        self.write(rel, text[:start] + block + text[end + len(tail):])

    def replace_within(self, rel, head, tail, edits):
        """Makes the edits ((old, new, count), ...) between head and the first
        tail after it, where each old occurs count times."""
        text = self.read(rel)
        if text.count(head) != 1:
            raise PatchError(f"{rel}: {text.count(head)} occurrences of {head!r}, expected 1")
        start = text.index(head) + len(head)
        end = text.find(tail, start)
        if end < 0:
            raise PatchError(f"{rel}: no {tail!r} after {head!r}")
        body = text[start:end]
        for old, new, count in edits:
            if body.count(old) != count:
                raise PatchError(f"{rel}: {body.count(old)} occurrences of {old!r} after {head!r}, expected {count}")
            body = body.replace(old, new)
        self.write(rel, text[:start] + body + text[end:])

    def expect(self, rel, text, count=1):
        """Checks that text the patch relies on is there as it was."""
        found = self.read(rel).count(text)
        if found != count:
            raise PatchError(f"{rel}: {found} occurrences of {text!r}, expected {count}")

    def write_bytes(self, rel, data):
        (self.root / rel).write_bytes(data)

    def remove(self, rel):
        (self.root / rel).unlink()

    def sha256(self, rel):
        p = self.root / rel
        if not p.is_file():
            raise PatchError(f"{rel}: missing; upstream changed it")
        return hashlib.sha256(p.read_bytes()).hexdigest()

    def replace_file(self, rel, sha256, data):
        """Replaces a file that is the one expected (by its SHA-256); data
        None removes it."""
        found = self.sha256(rel)
        if found != sha256:
            raise PatchError(f"{rel}: SHA-256 {found}, expected {sha256}; upstream changed it")
        if data is None:
            self.remove(rel)
        else:
            self.write_bytes(rel, data)

    def sources(self):
        """The client's own sources: what the bundle is built from, without
        tests, their mocks and fixtures, and the build scripts."""
        for p in sorted((self.root / "src").rglob("*")):
            rel = p.relative_to(self.root).as_posix()
            if (p.suffix not in (".ts", ".tsx", ".js", ".mjs", ".scss") or not p.is_file()
                    or re.search(r"\.(test|spec)\.|^src/(tests|scripts|mock)/|/fixtures/", rel)):
                continue
            yield rel


# --- configuration -----------------------------------------------------------


def load_env(path):
    out = {}
    for n, line in enumerate(pathlib.Path(path).read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise PatchError(f"{path}:{n}: expected KEY=VALUE")
        out[key.strip()] = value.strip()
    return out


class Config:
    def __init__(self, upstream, app, server_url, rsa_pem, target, build_id, edge_ws_urls=""):
        def need(env, key):
            if not env.get(key):
                raise PatchError(f"{key} is not set")
            return env[key]

        def number(env, key):
            value = need(env, key)
            if not re.fullmatch(r"[1-9]\d*", value):
                raise PatchError(f"{key} {value!r} is not a positive number")
            return int(value)

        self.layer = number(upstream, "UPSTREAM_LAYER")
        self.version = need(upstream, "UPSTREAM_VERSION")
        self.build = need(upstream, "UPSTREAM_BUILD")
        self.node = need(upstream, "NODE_VERSION")
        _version(self.node, "NODE_VERSION")
        self.pnpm = need(upstream, "PNPM_VERSION")

        self.app_name = need(app, "PLUMA_APP_NAME")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 .-]*", self.app_name):
            raise PatchError(f"PLUMA_APP_NAME {self.app_name!r}: letters, digits, spaces, dots and dashes only")
        self.api_id = number(app, "PLUMA_API_ID")
        self.api_hash = need(app, "PLUMA_API_HASH")
        if not re.fullmatch(r"[0-9a-f]{32}", self.api_hash):
            raise PatchError("PLUMA_API_HASH must be 32 lowercase hex digits")

        # The release of the site (update_prompts): the commit of this
        # repository it is built from, and the epoch of mandatory releases.
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", build_id):
            raise PatchError(f"build id {build_id!r}: the full commit hash of this repository")
        self.build_id = build_id
        epoch = need(app, "PLUMA_REQUIRED_EPOCH")
        if not re.fullmatch(r"0|[1-9]\d{0,8}", epoch):
            raise PatchError(f"PLUMA_REQUIRED_EPOCH {epoch!r} is not a number from 0")
        self.required_epoch = int(epoch)

        self.server_url = parse_server_url(server_url)
        self.edge_ws_urls = parse_edge_ws_urls(edge_ws_urls, self.server_url)

        n, e = parse_pkcs1_public_key(rsa_pem)
        if len(n) * 8 != 2048:
            raise PatchError(f"RSA key: {len(n) * 8} bits, the clients expect 2048")
        self.modulus = n.hex()
        self.exponent = e.hex()
        self.fingerprint = key_fingerprint(n, e)

        if target not in ("server", "dev"):
            raise PatchError(f"target {target!r}: server or dev")
        self.target = target

    def record(self):
        return {
            "target": self.target,
            "app_name": self.app_name,
            "api_id": self.api_id,
            "api_hash": self.api_hash,
            "layer": self.layer,
            "server_url": self.server_url,
            "edge_ws_urls": self.edge_ws_urls,
            "modulus": self.modulus,
            "exponent": self.exponent,
            "fingerprint": f"{self.fingerprint:#018x}",
            "build_id": self.build_id,
            "required_epoch": self.required_epoch,
        }


# --- the patch ---------------------------------------------------------------


def patch_manifest(tree, rel, c):
    """The name of the installed app; no claim on t.me and telegram.me links,
    no GCM sender id of Telegram's web push and no screenshot of Telegram's
    interface for the install sheet."""
    m = json.loads(tree.read(rel))
    if m.get("name") != "Telegram Web" or m.get("short_name") != "Telegram Web" or "description" not in m:
        raise PatchError(f"{rel}: no name \"Telegram Web\" and description; upstream changed it")
    origins = [s.get("origin") for s in m.get("scope_extensions", [])]
    if origins != ["https://t.me", "https://telegram.me"]:
        raise PatchError(f"{rel}: scope_extensions {origins}, expected t.me and telegram.me; upstream changed it")
    if "gcm_sender_id" not in m:
        raise PatchError(f"{rel}: no gcm_sender_id; upstream changed it")
    screenshots = [s.get("src") for s in m.get("screenshots", [])]
    if screenshots != [SCREENSHOT[0]]:
        raise PatchError(f"{rel}: screenshots {screenshots}, expected {SCREENSHOT[0]}; upstream changed it")
    m["name"] = m["short_name"] = m["description"] = c.app_name
    del m["scope_extensions"], m["gcm_sender_id"], m["screenshots"]
    tree.write(rel, json.dumps(m, indent=4, ensure_ascii=False) + "\n")


# --- the brand -----------------------------------------------------------------
#
# Pluma's name, icons, link scheme and colours instead of Telegram's (task
# 017 of the server repository). What the user sees and the links the
# client makes change; keys, identifiers, file names, storage, the mini-app
# API (window.Telegram) and the URLs of Telegram's sites stay as they are.

# Where the footer of the menu points: the source of this build (GPL).
SOURCE_URL = "https://github.com/sckraaa/pluma-web"

# Pluma's icons and logos, and the star of the Premium popup in Pluma's
# Premium gradient (brand/web, rendered from brand/src by brand/render.sh)
# over Telegram's, file for file: (path in public/, SHA-256 of upstream's
# file). The file names stay: the page, the manifests and the code refer to
# them.
ICONS = (
    ("assets/img/android-chrome-144x144.png", "26de77d7358a970649c4d464f84fcb4792cdd1734b028218e8e6a1eb058eea97"),
    ("assets/img/android-chrome-192x192.png", "25aa724658da8e71f5cc7c35ccbb43075866af5bed964edb09979caace667b0b"),
    ("assets/img/android-chrome-256x256.png", "c79b93e9363f51defd6b5553b95eff52fe981224ca59377f6d03e735f0d60047"),
    ("assets/img/android-chrome-36x36.png", "ab5b4acf3dd5f492328173bff187337e40306d75a1391c6c63d0098836a3e2eb"),
    ("assets/img/android-chrome-384x384.png", "46b3e824026103c48696e4a38c8c5dcb04bdb5999c1fa22650637812ffc7a51e"),
    ("assets/img/android-chrome-48x48.png", "d81b6945766e03d375eafd31ad4c133846eadc67ce4a990a09b2443150d664c7"),
    ("assets/img/android-chrome-512x512.png", "7b5056e3a67bf8af7221fb4150355a0c837c0eef4d7d68a7540a7b4879e9d64a"),
    ("assets/img/android-chrome-72x72.png", "728cf233c46950970b075e48e43dea0953950d7199239902a3a77cdbdc3105c8"),
    ("assets/img/android-chrome-96x96.png", "3b81f06abd10b77e6cd1459abebb3ed0f561182cafb3202c5eb60791b75db29d"),
    ("assets/img/apple-touch-icon-precomposed.png", "565ea1384a3192a5157aaf7778e611b43ffbee16c48eafb1fc125ab7447f5860"),
    ("assets/img/apple-touch-icon.png", "926cc27874313cb1f3a6fc23d89d98d5cde0e63a3bfd360beb5d02e9c62ea38e"),
    ("assets/img/favicon-16x16.png", "0d67b7e8ea46e3c959329a0e79a8c8b236187f452edc7049524245e4aa6bee21"),
    ("assets/img/favicon-194x194.png", "acea3f3abb19dcc93bfa9bdf04ca72c486f2cebb92763b1bc61a597e4af27077"),
    ("assets/img/favicon-32x32.png", "8e18aee6e70418e31cb2bb69f441ef33083586dd3a5c5d1d335562b840a9ac87"),
    ("assets/img/favicon.ico", "7e2388ec283fe17472ef02829a93da550af8f3ad4a975f50a0110bff61afe523"),
    ("assets/img/favicon_unread.ico", "56961b80cb7fb1c6e77c9b1dcf1d995f892e06188f6192732410155ad453edb4"),
    ("assets/img/icon_square_192.png", "2e56ea0195c439c727e5600fbb176970a538adb90528181364e7958f85cd0710"),
    ("assets/img/icon_square_384.png", "9b4fa9782486ef7df3c2f26bad6db92ebff7fa680f3e4dcd3fdbb89e140b97e5"),
    ("assets/img/icon_square_512.png", "b2ae9d5c074651e5b8f046b721c2347e9a1b24c889955f3b53e7fc56b4c2d7ab"),
    ("assets/img/logo.svg", "99af9dbb97466c5aee7f24d195945670173a53674c6b0c54145b85cfa4de2f9a"),
    ("assets/img/logo_512.png", "fca7b065e3ec334e6079df22d6d9ff995de72ffa8f22624fefcd0f80b30f9168"),
    ("assets/img/logo_filled.svg", "f85f2b6f6742602656fecf24cc7db86c688d80d156603812043da8b1dc6f9ac6"),
    ("assets/img/logo_filled_rounded.png", "8ab1180b4a61c62cff09a758560a0de4dcbc0e1f5ba9964b38d06b8c7d8dbc56"),
    ("assets/img/logo_padded.svg", "eeb79b0ae5da35d3433de6edeec3a0e3cce9c24f517dbad26ed97e852666c8f4"),
    ("assets/img/logo_plain.svg", "9965ccf211b32e0b65422e36104457981488eda7846a159e8194bead08efebd7"),
    ("assets/img/masked copy.svg", "c5d4d2bf0a128dcfcea1a2dc2a60c54801aa0c5cb6a82463c2e3cb0d01d0ea87"),
    ("assets/img/masked.svg", "69303a550a2d739ec1e9d5cf7704dc9e09fc05886b190780ec96c1cbefbabf92"),
    ("assets/img/mstile-144x144.png", "38f3f7b80b5b511de76b9d1b3f18803e532eb896081acf2ab96e581d1df219e7"),
    ("assets/img/mstile-150x150.png", "38293e121dc13c201f737fcfdb004f9edc8234f257373bb61f32844299bc7523"),
    ("assets/img/mstile-310x150.png", "4b7b6fd06c7d9331a5b6a97857a1577cee15dcd18535d120bb3f98b7bbed8714"),
    ("assets/img/mstile-310x310.png", "c711dbfec7bbab5b812b3ff36a18d41ab9a492739d93ba950cfcdfc3e212ff0e"),
    ("assets/img/mstile-70x70.png", "1c0d3d1571e91eceebd4441fcfb4e3b2643cc5cd01fbbba95d80ee56f3fccf4a"),
    ("assets/img/safari-pinned-tab.svg", "69303a550a2d739ec1e9d5cf7704dc9e09fc05886b190780ec96c1cbefbabf92"),
    ("assets/img/premium-star.png", "5b32d2439fc18a678a13e9c678a4bbee81f5fb9641d99f1e926a3cb45bf229ca"),
    ("assets/img/premium-star@2x.png", "09824a4d965ef8ddff27a023baad605f88b7295355c46ae1de906d6b8e1ba029"),
)

# Telegram's interface in a screenshot, for the install sheet of the web app
# (path in public/, SHA-256): removed, and the manifests lose it.
SCREENSHOT = ("assets/img/screenshot.jpg", "af2c7c5422f764adbc7f2f1febc254c978dc7d05d97b5d7934c15eeef6e8c1f0")

# Upstream's message about the new version, put in the service chat of every
# signed-in account once per version: it names Telegram and Telegram Premium
# and links to t.me. A version with no file has no message
# (apiUpdatesManager.deliverChangelog): (path in public/, SHA-256), removed.
CHANGELOGS = (
    ("changelogs/en_2.3.md", "620765b8b83588fd97cb9f3911a1ccb45cdb89683a2d13fe0bb5c57ca083eaad"),
    ("changelogs/ru_2.3.md", "2b945d67852625b00ecc77fd39dbeedaecbab344c312e16472db7a10741663a0"),
)

# The built-in English strings. The word Telegram in a value becomes the
# app's name ("Pluma Premium", "Sign in to Pluma"); in a key, a comment or a
# URL (t.me/TelegramTips) it stays: (file, words renamed, words left).
STRINGS = (
    ("src/lang.ts", 272, 45),
    ("src/langSign.ts", 7, 0),
)
_STRING_ENTRY = re.compile(r"^(\s*'(?:[^'\\]|\\.)*':\s*)(.*)$")
_TELEGRAM_WORD = re.compile(r"(?:(?<![\w./@-])|(?<=\\n))Telegram(?!\w)")

# The link scheme: Pluma's apps speak plm://, so that tg:// stays with
# Telegram's apps installed beside them, and a QR code of one signs in only
# Pluma's. The links the client makes: (file, text, occurrences); wrapUrl
# reads plm: links (rebrand) and gives them to the same handlers (tg_*).
PLM_LINKS = (
    ("src/pages/cards/SignQRCard.tsx", "'tg://login?token='", 1),
    ("src/components/instantView.tsx", "'tg://iv?url='", 2),
    ("src/lib/richTextProcessor/wrapTelegramRichText.ts", "'tg://iv?url='", 1),
    ("src/components/wrappers/joinVoiceChatAnchor.ts", "`tg://voicechat?", 1),
    ("src/lib/richTextProcessor/wrapRichText.ts", "'tg://bot_command?", 1),
    ("src/lib/richTextProcessor/index.ts", "'tg://search_hashtag?", 1),
    ("src/lib/settingsSearch/link.ts", "'tg://settings'", 1),
    # A TON address in a message.
    ("src/lib/richTextProcessor/wrapRichText.ts", "'tg://sendgrams?to='", 1),
    # The rich message composer and its checks: the schemes a link may have,
    # and a mention written as a link.
    ("src/components/chat/inputEditor/richMessage.ts", "url.startsWith('tg://user?')", 1),
    ("src/helpers/string/normalizeLinkUrl.ts", "  'tg:',\n", 1),
    ("src/helpers/string/normalizeLinkUrl.ts", "url.protocol === 'tg:'", 1),
    ("src/lib/appManagers/utils/richMessage/validateRichMessage.ts", "['http:', 'https:', 'tg:', 'tonsite:']", 1),
    # What makes the composer's text a candidate for an automatic link.
    ("src/lib/richTextProcessor/inferRichMessageNoAutolink.ts", "|tg:\\/\\/|", 1),
    # What a plm: link nothing handles is told apart by.
    ("src/lib/internalLinkProcessor.ts", "element.href.replace(/^tg:(?:", 1),
)
_TG_LINK = re.compile(r"['\"`]tg:|\^tg:|\btg:\\?/\\?/")
_COMMENT = re.compile(r"/\*.*?\*/|(?<![:\\])//[^\n]*", re.S)

# The accent of the light theme (the dark one's is #9dbb9f): the Windows
# tile and the unread count drawn over the favicon.
ACCENT = "#5b7a5e"

# The colours of the default light (day) and dark (night) themes, "graphite
# and sage": (colour, upstream's, Pluma's). The light, dark-blue and
# accent presets the user picks stay as upstream has them.
THEME_COLORS = {
    "day": (
        ("primary-color", "#3390ec", "#5b7a5e"),
        ("message-out-primary-color", "#5CA853", "#5b7a5e"),
        ("message-background-color", "#ffffff", "#f1f2f0"),
        ("primary-text-color", "#000000", "#111111"),
        ("secondary-text-color", "#707579", "#6b6f6b"),
        ("saved-color", "#359AD4", "#5b7a5e"),
        ("background-color", "#f4f4f5", "#f4f5f4"),
        ("border-color", "#dfe1e5", "#dfe2df"),
        ("secondary-color", "#c4c9cc", "#c4c9c4"),
    ),
    "night": (
        ("primary-color", "#8774E1", "#9dbb9f"),
        ("message-out-primary-color", "#8774E1", "#b2ceb4"),
        ("message-background-color", "#212121", "#232623"),
        ("surface-color", "#212121", "#131513"),
        ("primary-text-color", "#ffffff", "#e8ece8"),
        ("secondary-text-color", "#aaaaaa", "#9aa29a"),
        ("saved-color", "#8774E1", "#9dbb9f"),
        ("background-color", "#181818", "#0c0e0c"),
        ("body-background-color", "#181818", "#0c0e0c"),
        ("border-color", "#0f0f0f", "#070807"),
        ("secondary-color", "#707579", "#6e756e"),
        ("input-search-background-color", "#181818", "#0c0e0c"),
    ),
}

# The default themes' settings (state.ts): the accent, the outgoing bubble
# (Web K draws no gradient: the first colour of the palette's), its time and
# checks (outbox accent), and the wallpaper's gradient, sage instead of
# Telegram's green and purple-blue; (Telegram's, Pluma's).
THEME_SETTINGS = (
    ("    accent_color: 0x3390ec,\n    message_colors: [0x5CA853],\n",
     "    // pluma: graphite and sage.\n"
     "    accent_color: 0x5B7A5E,\n    message_colors: [0xE3EAE2],\n    outbox_accent_color: 0x5B7A5E,\n"),
    ("        background_color: 0xdbddbb,\n        second_background_color: 0x6ba587,\n"
     "        third_background_color: 0xd5d88d,\n        fourth_background_color: 0x88b884\n",
     "        background_color: 0xd5ddd3,\n        second_background_color: 0x8fa992,\n"
     "        third_background_color: 0xc9d4c5,\n        fourth_background_color: 0xa3b8a4\n"),
    ("    accent_color: 0x8774E1,\n    message_colors: [0x8774E1],\n",
     "    // pluma: graphite and sage.\n"
     "    accent_color: 0x9DBB9F,\n    message_colors: [0x2C3A2D],\n    outbox_accent_color: 0xB2CEB4,\n"),
    ("        background_color: 0xfec496,\n        second_background_color: 0xdd6cb9,\n"
     "        third_background_color: 0x962fbf,\n        fourth_background_color: 0x4f5bd5\n",
     "        background_color: 0x9dbb9f,\n        second_background_color: 0x4f6e52,\n"
     "        third_background_color: 0x7fa082,\n        fourth_background_color: 0x5b7a5e\n"),
    # What the wallpapers' average gives (highlightingColor), until the
    # client computes it: service messages, and the title bar of the
    # installed app on a desktop.
    ("  baseThemeClassic: 'hsla(86.4, 43.846153%, 45.117647%, .4)',\n"
     "  baseThemeNight: 'hsla(299.142857, 44.166666%, 37.470588%, .4)',\n",
     "  baseThemeClassic: 'hsla(120, 26.503759%, 48.049019%, .4)',\n"
     "  baseThemeNight: 'hsla(123.870967, 26.115537%, 33.009803%, .4)',\n"),
)

# People's identity colours: the seven Telegram gives a user or chat by its
# id, or the one a user picked (getPeerColorIndexByPeer: peer.color, else
# id % 7), in the order of DialogColors. Web K draws each with a letter
# avatar gradient, the same in every theme (base.scss, avatar-color: top,
# bottom), and a name colour for names in groups and the bars of replies and
# link previews (getPeerColorById.ts, DialogColorsFg): one for every theme,
# unless the server's help.getPeerColors gives colours for the identity
# (setPeerColors, replaceColors). Ids 7 and above have the server's colours
# only and stay as they are.
IDENTITIES = ("red", "orange", "violet", "green", "cyan", "blue", "pink")

# Pluma's identity colours; the other five stay Telegram's. Blue is the
# palette's sage and cyan a teal without Telegram's blue. A dark theme takes
# its own name colour where Pluma's differs from the light one: blue a light
# sage, cyan the one of Telegram's Android app at night, a teal as well
# (upstream has no dark name colour of its own: None).
# (colour, upstream's, Pluma's)
IDENTITY_COLORS = {
    "cyan": (
        ("avatar top", "#53edd6", "#5BCBC4"),
        ("avatar bottom", "#28c9b7", "#2C9C98"),
        ("name", "#309EBA", "#1F8A80"),
        ("dark name", None, "#53CCC6"),
    ),
    "blue": (
        ("avatar top", "#5CAFFA", "#7FA082"),
        ("avatar bottom", "#408ACF", "#5B7A5E"),
        ("name", "#368AD1", "#4F6E52"),
        ("dark name", None, "#9DBB9F"),
    ),
}
_IDENTITY_KEYS = ("avatar top", "avatar bottom", "name", "dark name")

# Telegram's blue avatar gradient as a plain blue, the avatar of Archived
# Chats in the chat list and the icon of its popup: the identity's avatar
# colours, sage. (file, identity)
IDENTITY_AS_PLAIN = (
    ("src/components/archiveDialog.module.scss", "blue"),
    ("src/components/featureDetailsIconSticker.module.scss", "blue"),
)

# White text and icons on an accent fill. The dark theme's accent is a light
# sage, so they take --on-primary-color, which themeController sets from
# the accent: dark on a light one, white on the others. (file, rule): the
# one colour declaration in each changes.
ON_PRIMARY = (
    ("src/scss/partials/_button.scss",
     ".btn-color-primary {\n" "  background: var(--primary-color);\n" "  color: #fff;\n"),
    ("src/scss/partials/_button.scss",
     "  background-color: var(--primary-color);\n" "  text-align: center;\n" "  font-size: 1.5rem;\n"
     "  color: #fff;\n"),
    ("src/scss/partials/_chat.scss",
     "\t.btn-send {\n" "    --size: 2.5rem;\n" "    color: #fff !important;\n" "    background-color: var(--primary-color) !important;\n"),
    ("src/scss/partials/_chat.scss",
     "      background-color: var(--primary-color);\n" "      display: flex;\n" "      align-items: center;\n"
     "      padding: 0 .75rem;\n" "      // justify-content: center;\n"
     "      margin-inline-start: var(--commands-margin-left);\n" "      cursor: pointer;\n" "      color: #fff;\n"),
    ("src/scss/partials/_chat.scss",
     "        background-color: var(--primary-color);\n" "        font-size: 1.375rem;\n" "        color: #fff;\n"),
    ("src/scss/partials/_chatInlineHelper.scss",
     "          &.empty {\n" "            color: #fff;\n" "            text-transform: uppercase;\n"
     "            font-size: 1.75rem;\n" "            background-color: var(--primary-color);\n"),
    ("src/scss/partials/_chatMarkupTooltip.scss",
     "\t\t&.active {\n" "\t\t\tcolor: #fff !important;\n" "\t\t\tbackground-color: var(--primary-color) !important;\n"),
    ("src/scss/partials/_chatPinned.scss",
     "    background-color: var(--primary-color);\n" "    color: #fff;\n" "    border: none;\n"),
    ("src/scss/partials/_checkbox.scss",
     "      use {\n" "        stroke: #fff;\n"),
    ("src/scss/partials/_poll.scss",
     "        color: #fff;\n" "        background: var(--primary-color);\n"),
    ("src/scss/partials/_searchSuper.scss",
     "        color: #fff;\n" "        text-transform: uppercase;\n" "        background-color: var(--primary-color);\n"),
    ("src/scss/partials/_topbarSearch.scss",
     "          background-color: var(--primary-color) !important;\n" "          color: #fff;\n"),
    ("src/scss/partials/_voiceRecordingPanel.scss",
     "    background-color: var(--primary-color);\n" "    color: #fff !important;\n"),
    ("src/scss/partials/_leftSidebar.scss",
     "      color: var(--badge-text-color) !important;\n"
     "      background-color: var(--primary-color) !important;\n"),
    ("src/scss/partials/popups/_datePicker.scss",
     "        color: var(--badge-text-color) !important;\n"
     "        background-color: var(--primary-color) !important;\n"),
    ("src/scss/partials/popups/_datePicker.scss",
     "      &.active {\n" "        color: var(--badge-text-color);\n" "\n" "        &::before {\n"
     "          background-color: var(--primary-color) !important;\n"),
    ("src/scss/partials/popups/_giftPremium.scss",
     "    background-color: var(--primary-color);\n" "    border-radius: 6px;\n" "    color: #fff;\n"),
    ("src/components/call/callLogo.module.scss",
     "  background-color: var(--primary-color);\n" "  color: #fff;\n"),
    ("src/components/featureDetailsIconSticker.module.scss",
     "  background-color: var(--primary-color);\n" "\n" "  color: white;\n"),
    ("src/components/popups/sendGift.module.scss",
     "  background-color: var(--primary-color);\n" "  color: #fff;\n"),
    ("src/components/popups/starGiftValue.module.scss",
     "  background: var(--primary-button-color);\n" "  color: #fff;\n"),
    ("src/components/wallet/tonConnect/tonConnect.module.scss",
     "  background-color: var(--primary-color);\n" "  color: #fff;\n"),
    ("src/components/chat/inputEditor/style.scss",
     "    background-color: var(--primary-color);\n" "    border: 0;\n" "    border-radius: .3125rem;\n" "    color: #fff;\n"),
    ("src/components/popups/webAppLocationAccess.module.scss",
     "  background: var(--primary-color);\n" "  color: var(--white);\n"),
)
_WHITE_ON_PRIMARY = re.compile(r"(?<![\w-])((?:color|stroke): )(?:#fff|white|var\(--white\)|var\(--badge-text-color\))")

# The verified badge (generateVerifiedIcon.ts) of verified users, bots,
# groups and channels, wherever a name carries it: Telegram's rosette, a
# symbol of index.html with the check cut out of it, over a square that
# shows through as the check. The rosette is the theme's accent, as upstream
# draws it, so it is sage in Pluma's themes; the check is what sits on an
# accent fill (--on-primary-color): white as upstream has it on a dark
# accent, dark on the dark theme's light sage. The selected chat and a
# profile over its photo turn the rosette over and hide the check, as
# upstream does (the selected chat's colours are changed with the rest of
# that row). (file, upstream's, Pluma's)
VERIFIED_BADGE = (
    ("src/scss/base.scss",
     ".verified-icon {\n  &-svg {\n    width: 1rem;\n    height: 1rem;\n  }\n\n"
     "  &-check {\n    fill: #fff;\n  }\n\n"
     "  &-background {\n    fill: var(--primary-color);\n  }\n}\n",
     ".verified-icon {\n  &-svg {\n    width: 1rem;\n    height: 1rem;\n  }\n\n"
     "  &-check {\n    fill: var(--on-primary-color); // pluma: what sits on the accent\n  }\n\n"
     "  &-background {\n    fill: var(--primary-color);\n  }\n}\n"),
    # The verification row of a profile draws the rosette in the grey of its
    # text, no accent fill: the check stays white there, as upstream has it.
    ("src/scss/partials/_profile.scss",
     "    .verified-icon {\n      &-background {\n        fill: currentColor;\n      }\n    }\n",
     "    .verified-icon {\n      &-background {\n        fill: currentColor;\n      }\n\n"
     "      &-check {\n        fill: #fff; // pluma: a grey rosette, not the accent fill\n      }\n    }\n"),
)
# What these colours rely on: the badge's two layers, the square under the
# rosette that shows through as the check, as upstream draws them.
# (file, text)
VERIFIED_BADGE_SHAPE = (
    ("src/components/generateVerifiedIcon.ts",
     "  use.setAttributeNS(null, 'href', '#verified-icon-background');\n"
     "  use.classList.add('verified-icon-background');\n"),
    ("src/components/generateVerifiedIcon.ts",
     "  use2.setAttributeNS(null, 'href', '#verified-icon-check');\n"
     "  use2.classList.add('verified-icon-check');\n"),
    ("src/components/generateVerifiedIcon.ts", "  svg.append(use2, use);\n"),
    ("index.html", '        <path id="verified-icon-check" d="M8 8H18V18H8V8Z" />\n'),
)
# A white check of the badge in a stylesheet: only the profile's grey one.
_WHITE_CHECK = re.compile(r"&-check \{\n\s*fill: (?:#fff\b|#ffffff\b|white\b|var\(--white\))", re.IGNORECASE)


def verify_verified_badge(sources):
    for rel, _, new in VERIFIED_BADGE:
        if sources[rel].count(new) != 1:
            raise PatchError(f"{rel}: the verified badge is not in Pluma's colours")
    for rel, text in sources.items():
        found = len(_WHITE_CHECK.findall(text)) if rel.endswith(".scss") else 0
        if found != (1 if rel == VERIFIED_BADGE[1][0] else 0):
            raise PatchError(f"{rel}: {found} white checks of the verified badge; on the accent it is "
                             "--on-primary-color")


def mark_logo():
    """The sign-in page's logo, from brand/src/pluma-mark.svg: the ring in
    the theme's text colour and the feathers in it at the opacities that
    give the kit's greys on white, so that it reads on a dark theme too.
    160 units square, as the logo it replaces."""
    svg = (BRAND / "src/pluma-mark.svg").read_text(encoding="utf-8")
    if 'viewBox="64 80 392 336"' not in svg:
        raise PatchError("brand/src/pluma-mark.svg: not the viewBox 64 80 392 336 the logo is laid out for")
    strokes = re.findall(r'<path fill="none" stroke="#([0-9A-F]{6})" stroke-width="(\d+)"([^>]*?) d="([^"]+)"/>', svg)
    if [s[0] for s in strokes] != ["111111", "4A4A4A", "8A8A8A", "BDBDBD"]:
        raise PatchError("brand/src/pluma-mark.svg: not the ring and three feathers in the kit's greys")
    paths = []
    for color, width, rest, d in strokes:
        opacity = (255 - int(color[:2], 16)) / (255 - 0x11)
        attrs = f' stroke-width="{width}"' + (f' stroke-opacity="{opacity:.2f}"' if opacity < 1 else "")
        if "stroke-linejoin" in rest:
            attrs += ' stroke-linejoin="round"'
        paths.append(f'<path{attrs} d="{d}"/>')
    # The mark is 392 units wide around (260, 248): 152 of the 160.
    return ('<g id="logo" fill="none" stroke-linecap="round" style="stroke: var(--primary-text-color)" '
            'transform="translate(80 80) scale(.3878) translate(-260 -248)">' + "".join(paths) + "</g>")


def rename_strings(tree, rel, name, renamed, left):
    """The word Telegram in the values of a language file becomes name."""
    count = 0
    lines = []
    for line in tree.read(rel).split("\n"):
        m = _STRING_ENTRY.match(line)
        if m:
            value, n = _TELEGRAM_WORD.subn(name, m.group(2))
            line = m.group(1) + value
            count += n
        lines.append(line)
    text = "\n".join(lines)
    if count != renamed:
        raise PatchError(f"{rel}: Telegram in {count} strings, expected {renamed}; review the new ones")
    if text.count("Telegram") != left:
        raise PatchError(f"{rel}: Telegram {text.count('Telegram')} times in keys, comments and URLs, "
                         f"expected {left}; review the new ones")
    tree.write(rel, text)


PEER_COLORS = "src/lib/appManagers/utils/peers/getPeerColorById.ts"
_NAME_COLORS = re.compile(r"^const DialogColorsFg: Array<string\[\]> = \[(\['#[0-9A-Fa-f]{6}'\](?:, \['#[0-9A-Fa-f]{6}'\])*)\];$",
                          re.M)


def identity_colors(tree):
    """People's identity colours as IDENTITY_COLORS has them: the letter
    avatars (and the notification's picture, which reads their colours), the
    name colours of the light themes and of the dark ones, and the places
    that take an identity's avatar gradient as a plain colour."""
    rel = PEER_COLORS
    tree.expect("src/lib/appManagers/utils/peers/dialogColors.ts",
                "export const DialogColors = [" + ", ".join(f"'{n}'" for n in IDENTITIES) + "] as const;\n")
    colors = {}
    for identity, table in IDENTITY_COLORS.items():
        if identity not in IDENTITIES or tuple(k for k, _, _ in table) != _IDENTITY_KEYS:
            raise PatchError(f"IDENTITY_COLORS: {identity!r}: one of {IDENTITIES}, with {_IDENTITY_KEYS}")
        colors[identity] = {k: (old, new) for k, old, new in table}

    # The letter avatars.
    for identity, c in colors.items():
        tree.replace("src/scss/base.scss",
                     f'  @include avatar-color("{identity}", {c["avatar top"][0]}, {c["avatar bottom"][0]});\n',
                     f'  @include avatar-color("{identity}", {c["avatar top"][1]}, {c["avatar bottom"][1]}); // pluma\n')
    # The wallet's own blue, Telegram's blue identity at its end.
    tree.replace("src/components/wallet/wallet.module.scss", "background: linear-gradient(#70a7db, #408acf);",
                 "background: linear-gradient(var(--peer-avatar-blue-top), var(--peer-avatar-blue-bottom)); // pluma")
    for plain, identity in IDENTITY_AS_PLAIN:
        if identity not in colors:
            raise PatchError(f"IDENTITY_AS_PLAIN: {identity!r} is not in IDENTITY_COLORS")
        c = colors[identity]
        tree.replace(plain, f"background: linear-gradient({c['avatar top'][0]}, {c['avatar bottom'][0]});",
                     f"background: linear-gradient(var(--peer-avatar-{identity}-top), "
                     f"var(--peer-avatar-{identity}-bottom)); // pluma: the {identity} identity's")

    # The name colours: Pluma's of the light themes in the built-in list.
    found = _NAME_COLORS.findall(tree.read(rel))
    if len(found) != 1:
        raise PatchError(f"{rel}: {len(found)} lists DialogColorsFg of one colour per identity, expected 1")
    names = re.findall(r"'(#[0-9A-Fa-f]{6})'", found[0])
    if len(names) != len(IDENTITIES):
        raise PatchError(f"{rel}: DialogColorsFg has {len(names)} colours, expected {len(IDENTITIES)}")
    old_names = list(names)
    for identity, c in colors.items():
        i = IDENTITIES.index(identity)
        if names[i] != c["name"][0]:
            raise PatchError(f"{rel}: the name colour of {identity} is {names[i]}, expected {c['name'][0]}; "
                             "upstream changed it")
        names[i] = c["name"][1]

    def name_list(values):
        return "const DialogColorsFg: Array<string[]> = [" + ", ".join(f"['{v}']" for v in values) + "];\n"

    tree.replace(rel, name_list(old_names),
                 f"// pluma: Pluma's {' and '.join(colors)}; the light themes' colours.\n" + name_list(names))
    # A dark theme's own where Pluma's differ. Web K keeps one name colour
    # for every theme and takes a dark one only from the server's
    # help.getPeerColors. setPeerColors also writes a theme's colours over
    # the built-in list, which the next theme would start from: it starts
    # from a copy.
    dark = ", ".join(f"{IDENTITIES.index(identity)}: ['{c['dark name'][1]}']" for identity, c in colors.items()
                     if c["dark name"][1] != c["name"][1])
    tree.replace(rel, "const _DialogColorsFg = DialogColorsFg;\n",
                 "// pluma: a dark theme's name colours where Pluma's differ from the light\n"
                 "// ones above.\n"
                 f"const DialogColorsFgNight: {{[colorId: number]: string[]}} = {{{dark}}};\n"
                 "\n"
                 "// pluma: a copy: setPeerColors writes a theme's colours into DialogColorsFg,\n"
                 "// and the next theme starts from the built-in ones.\n"
                 "const _DialogColorsFg = DialogColorsFg.slice();\n")
    tree.replace(rel,
                 "  let newColors = replaceColors(_DialogColorsFg.slice(), peerColorOptions);\n"
                 "  if(themeController.isNight()) {\n",
                 "  // pluma: the theme's built-in colours, then the server's.\n"
                 "  const isNight = themeController.isNight();\n"
                 "  let newColors = replaceColors(\n"
                 "    _DialogColorsFg.map((colors, colorId) => (isNight && DialogColorsFgNight[colorId]) || colors),\n"
                 "    peerColorOptions\n"
                 "  );\n"
                 "  if(isNight) {\n")


def rebrand(tree, c):
    name = c.app_name

    # Icons and logos.
    for rel, sha256 in ICONS:
        tree.replace_file("public/" + rel, sha256, (BRAND / "web" / rel).read_bytes())
    tree.replace_file("public/" + SCREENSHOT[0], SCREENSHOT[1], None)
    # The file the message about this version is read from.
    tree.expect("src/lib/appManagers/apiUpdatesManager.ts",
                "fetch(`changelogs/${lang}_${newVersion.split(' ')[0]}.md`)")
    for rel, sha256 in CHANGELOGS:
        tree.replace_file("public/" + rel, sha256, None)
    # The sign-in page's logo, a symbol of the page used as 160 units square.
    tree.replace_block("index.html", '        <path id="logo" fill-rule="evenodd" d="M80,0 ', '"/>\n',
                       "        " + mark_logo() + "\n",
                       must_contain=("M114.262551,46.4516129",))
    tree.expect("src/pages/cards/SignInCard.tsx",
                '<svg class={styles.logo} xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 160">\n'
                '                <use href="#logo"/>\n')
    # The QR code's logo (logo_padded.svg) carries its own colours: the code
    # tints the first CSS fill of the file, and Pluma's has none.
    tree.expect("src/helpers/qrCode/paintQrCode.ts", "text.replace(/(fill:).+?(;)/, `$1${logoColor}$2`)")
    # Windows tiles.
    tree.replace("index.html", '    <meta name="msapplication-TileColor" content="#2d89ef">\n',
                 f'    <meta name="msapplication-TileColor" content="{ACCENT}">\n')
    tree.replace("public/browserconfig.xml", "<TileColor>#2d89ef</TileColor>", f"<TileColor>{ACCENT}</TileColor>")
    # The unread count over the favicon.
    tree.replace("src/lib/uiNotificationsManager.ts", "    ctx.fillStyle = '#3390ec';\n",
                 f"    ctx.fillStyle = '{ACCENT}'; // pluma: the accent\n")

    # The name.
    for rel, renamed, left in STRINGS:
        rename_strings(tree, rel, name, renamed, left)
    side = "src/components/sidebarLeft/index.ts"
    tree.replace(side,
                 "  btnMenuFooter.href = 'https://github.com/morethanwords/tweb/blob/master/CHANGELOG.md';\n",
                 "  // pluma: the source of this build.\n"
                 f"  btnMenuFooter.href = '{SOURCE_URL}';\n")
    tree.expect(side, "  t.textContent = getAppVersionText();\n")
    tree.replace("src/config/app.ts", "  return `Telegram Web${App.suffix} ${App.version} (${App.build})`;\n",
                 f"  return `{name} Web ${{App.version}} (${{App.build}})`;\n")
    tree.replace("src/lib/appManagers/apiUpdatesManager.ts",
                 "const pre = `**Telegram Web${App.suffix} ${langStr} ${newVersion}**\\n\\n`;",
                 f"const pre = `**{name} Web ${{langStr}} ${{newVersion}}**\\n\\n`;")
    # The service account (777000) until the server's user arrives.
    tree.replace("src/lib/appManagers/appMessagesManager.ts", "        first_name: 'Telegram',\n        phone: '42777'",
                 f"        first_name: '{name}',\n        phone: '42777'")
    push = "src/lib/serviceWorker/push.ts"
    tree.replace(push, "    push_message_error: 'Telegram is syncing in the background...',\n",
                 f"    push_message_error: '{name} is syncing in the background...',\n")
    tree.replace(push, "ctx.registration.showNotification('Telegram Web', {", f"ctx.registration.showNotification('{name}', {{")
    tree.replace(push, "  let title = obj.title || 'Telegram';\n", f"  let title = obj.title || '{name}';\n")
    tree.replace(push, "    title = 'Telegram';\n    body = lang.push_message_nopreview;\n",
                 f"    title = '{name}';\n    body = lang.push_message_nopreview;\n")

    # Entry points to Telegram's own services, of no use with Pluma.
    tree.replace(side,
                 "    }, {\n"
                 "      icon: 'help',\n"
                 "      text: 'TelegramFeatures',\n"
                 "      onClick: () => {\n"
                 "        const url = I18n.format('TelegramFeaturesUrl', true);\n"
                 "        appImManager.openUrl(url);\n"
                 "      },\n"
                 "      separator: !App.isMainDomain\n"
                 "    }, {\n"
                 "      icon: 'bug',\n"
                 "      text: 'ReportBug',\n"
                 "      onClick: () => {\n"
                 "        const a = document.createElement('a');\n"
                 "        setBlankToAnchor(a);\n"
                 "        a.href = 'https://bugs.telegram.org/?tag_ids=40&sort=time';\n"
                 "        document.body.append(a);\n"
                 "        a.click();\n"
                 "        setTimeout(() => {\n"
                 "          a.remove();\n"
                 "        }, 0);\n"
                 "      }\n"
                 "    }, {\n",
                 "    }, {\n"
                 "      // pluma: no \"Telegram Features\" (t.me/TelegramTips) and \"Report Bug\"\n"
                 "      // (bugs.telegram.org): Telegram's own services.\n")

    # The link scheme.
    for rel, text, count in PLM_LINKS:
        tree.replace(rel, text, text.replace("tg:", "plm:"), count)
    tree.replace("src/lib/richTextProcessor/wrapUrl.ts",
                 "  } else if((tgMatch = url.match(/^tg:(?:\\/\\/)?(.+?)(?:\\?|$)/))) {\n",
                 "  } else if((tgMatch = url.match(/^plm:(?:\\/\\/)?(.+?)(?:\\?|$)/))) { // pluma: plm://, not tg://\n")

    # The colours.
    theme = "src/helpers/themeController.ts"
    for base, colors in THEME_COLORS.items():
        tree.replace_within(theme, f"  {base}: {{\n", "\n  },\n",
                            [(f"'{key}': '{old}'", f"'{key}': '{new}'", 1) for key, old, new in colors])
    tree.replace(theme,
                 "import {changeColorAccent, ColorRgb, ensureTextContrast, getAccentColor, ",
                 "import {changeColorAccent, ColorRgb, computePerceivedBrightness, ensureTextContrast, getAccentColor, ")
    tree.replace(theme,
                 "    applyAppColor({\n"
                 "      name: 'primary-color',\n"
                 "      hex: newAccentHex,\n"
                 "      darkenAlpha: 0.04\n"
                 "    });\n",
                 "    applyAppColor({\n"
                 "      name: 'primary-color',\n"
                 "      hex: newAccentHex,\n"
                 "      darkenAlpha: 0.04\n"
                 "    });\n"
                 "\n"
                 "    // pluma: what sits on an accent fill (buttons, badges, the selected\n"
                 "    // chat): dark on a light accent such as the dark theme's sage, white\n"
                 "    // on the others.\n"
                 "    element.style.setProperty('--on-primary-color', "
                 "computePerceivedBrightness(newAccentRgb) > .65 ? '#131513' : '#ffffff');\n")
    tree.replace(theme,
                 "    let newMessageOutBackgroundColor = mixColors(myMessagesAccent, surfaceForMessage, messageLightenAlpha);\n"
                 "\n"
                 "    if(!isNight/*  || true */) {\n",
                 "    // pluma: a light, muted message colour (the sage of Pluma's light\n"
                 "    // theme) is the bubble as it is: mixed into the surface and saturated\n"
                 "    // by 63 points, it would turn bright green.\n"
                 "    const myMessagesHsla = rgbaToHsla(...myMessagesAccent);\n"
                 "    const isBubbleColor = !isNight && myMessagesHsla.l >= 85 && myMessagesHsla.s <= 30;\n"
                 "    let newMessageOutBackgroundColor = isBubbleColor ?\n"
                 "      myMessagesAccent :\n"
                 "      mixColors(myMessagesAccent, surfaceForMessage, messageLightenAlpha);\n"
                 "\n"
                 "    if(!isNight && !isBubbleColor) {\n")
    tree.replace(theme,
                 "      hex: isNight ? '#ffffff' : outgoingGradient ? keepReadableOnOutgoingMessageGradient(outgoingAccent, "
                 "outgoingGradient) : outgoingAccent,\n",
                 "      // pluma: the outbox accent colours the time and checks of a dark theme too.\n"
                 "      hex: isNight && !accentColor2 ? '#ffffff' : outgoingGradient ? "
                 "keepReadableOnOutgoingMessageGradient(outgoingAccent, outgoingGradient) : outgoingAccent,\n")
    for old, new in THEME_SETTINGS:
        tree.replace("src/config/state.ts", old, new)
    # Settings saved by a build before Pluma's colours keep Telegram's
    # defaults, which the theme does not reset by itself.
    load = "src/lib/appManagers/utils/state/loadState.ts"
    tree.replace(load,
                 "import {CommonState as StateCommon, State, COMMON_STATE_INIT, STATE_INIT, AppTheme} from '@config/state';\n",
                 "import {CommonState as StateCommon, State, COMMON_STATE_INIT, STATE_INIT, AppTheme, SETTINGS_INIT} "
                 "from '@config/state';\n")
    tree.replace(load,
                 "        theme.settings = [theme.settings as any];\n"
                 "        migrated = true;\n"
                 "      }\n"
                 "    });\n",
                 "        theme.settings = [theme.settings as any];\n"
                 "        migrated = true;\n"
                 "      }\n"
                 "    });\n"
                 "    // pluma: themes saved by a build before Pluma's colours keep Telegram's\n"
                 "    // default accent, bubbles and wallpaper; they get Pluma's.\n"
                 "    const telegramDefaults: {[base: string]: {accent: number, message: number, wallpaper: number}} = {\n"
                 "      baseThemeClassic: {accent: 0x3390ec, message: 0x5CA853, wallpaper: 0xdbddbb},\n"
                 "      baseThemeNight: {accent: 0x8774E1, message: 0x8774E1, wallpaper: 0xfec496}\n"
                 "    };\n"
                 "    themes.forEach((theme) => {\n"
                 "      theme.settings?.forEach((settings) => {\n"
                 "        const telegram = telegramDefaults[settings.base_theme?._];\n"
                 "        const pluma = SETTINGS_INIT.themes[0].settings.find((s) => s.base_theme._ === settings.base_theme?._);\n"
                 "        if(!telegram || !pluma) return;\n"
                 "        if(settings.accent_color === telegram.accent && settings.message_colors?.length === 1 &&\n"
                 "          settings.message_colors[0] === telegram.message) {\n"
                 "          settings.accent_color = pluma.accent_color;\n"
                 "          settings.message_colors = copy(pluma.message_colors);\n"
                 "          settings.outbox_accent_color = pluma.outbox_accent_color;\n"
                 "          migrated = true;\n"
                 "        }\n"
                 "        if(settings.wallpaper?.id === '' && settings.wallpaper.settings?.background_color === telegram.wallpaper) {\n"
                 "          settings.wallpaper = copy(pluma.wallpaper);\n"
                 "          settings.highlightingColor = pluma.highlightingColor;\n"
                 "          migrated = true;\n"
                 "        }\n"
                 "      });\n"
                 "    });\n")
    tree.replace("src/helpers/rowIconBackground.ts", "  blue: '#2196F3',\n", f"  blue: '{ACCENT}', // pluma: the accent, not blue\n")
    # People's identity colours: letter avatars, names, reply and link
    # preview bars.
    identity_colors(tree)

    base = "src/scss/base.scss"
    tree.replace(base, "  --badge-text-color: #fff;\n  --original-ripple-color: rgba(0, 0, 0, #{$hover-alpha});\n",
                 "  --badge-text-color: #fff;\n"
                 "  // pluma: what sits on an accent fill; themeController sets it per theme.\n"
                 "  --on-primary-color: #fff;\n"
                 "  --original-ripple-color: rgba(0, 0, 0, #{$hover-alpha});\n")
    tree.replace(base, "  --avatar-color-story-unread-from: #34c76f;\n  --avatar-color-story-unread-to: #3da1fd;\n",
                 "  // pluma: sage, not green and blue.\n"
                 "  --avatar-color-story-unread-from: #9DBB9F;\n  --avatar-color-story-unread-to: #5B7A5E;\n")
    tree.replace(base, "  --message-checkbox-color: #61c642;\n", "  --message-checkbox-color: var(--primary-color); // pluma\n")
    tree.replace(base,
                 "  --message-out-status-color: #fff;\n"
                 "  --message-out-time-color: rgba(255, 255, 255, .6);\n",
                 "  // pluma: the outbox accent (white unless a theme has one), as in the day theme.\n"
                 "  --message-out-status-color: var(--message-out-primary-color);\n"
                 "  --message-out-time-color: var(--message-out-status-color);\n")
    for rel, rule in ON_PRIMARY:
        new, n = _WHITE_ON_PRIMARY.subn(r"\1var(--on-primary-color)", rule)
        if n != 1:
            raise PatchError(f"ON_PRIMARY: {rule!r} has {n} colours, expected 1")
        tree.replace(rel, rule, new)
    # The feature icon's gradients are no accent fill: the glyph on them
    # stays white, as upstream draws it and as on letter avatars (the
    # archive's has the blue identity's colours).
    rel = "src/components/featureDetailsIconSticker.module.scss"
    tree.expect(rel, "  &:global(.background-gradient-", 3)
    for gradient in ("avatar", "archive", "stories"):
        tree.replace(rel, f"  &:global(.background-gradient-{gradient}) {{\n",
                     f"  &:global(.background-gradient-{gradient}) {{\n"
                     "    color: white; // pluma: a gradient, not the accent fill\n")
    tree.replace("src/scss/partials/_badge.scss",
                 "  &-primary {\n    background-color: var(--primary-color);\n  }\n",
                 "  &-primary {\n    background-color: var(--primary-color);\n    color: var(--on-primary-color); // pluma\n  }\n")
    tree.replace("src/scss/partials/_slider.scss",
                 "        .badge {\n          background-color: var(--primary-color);\n        }\n",
                 "        .badge {\n          background-color: var(--primary-color);\n"
                 "          color: var(--on-primary-color); // pluma\n        }\n")
    chatlist = "src/scss/partials/_chatlist.scss"
    tree.replace(chatlist,
                 "  .is-muted.backwards .dialog-subtitle-badge-gram {\n"
                 "    background-color: var(--chatlist-status-color);\n  }\n",
                 "  .is-muted.backwards .dialog-subtitle-badge-gram {\n"
                 "    background-color: var(--chatlist-status-color);\n"
                 "    color: var(--on-primary-color); // pluma\n  }\n")
    tree.replace(chatlist,
                 "  .no-unmuted-topic .dialog-subtitle-badge-pollvote {\n"
                 "    background-color: var(--secondary-color);\n  }\n",
                 "  .no-unmuted-topic .dialog-subtitle-badge-pollvote {\n"
                 "    background-color: var(--secondary-color);\n"
                 "    color: var(--badge-text-color); // pluma\n  }\n")
    # The selected chat, filled with the accent.
    tree.replace_within(chatlist, "      &.active {\n        --background: var(--primary-color) !important;\n",
                        "\n      }\n", (
                            ("#fff", "var(--on-primary-color)", 11),
                            ("color: white;", "color: var(--on-primary-color);", 1),
                            ("rgba(255, 255, 255, .7)", "color-mix(in srgb, var(--on-primary-color) 70%, transparent)", 1),
                            ("rgba(255, 255, 255, .2)", "color-mix(in srgb, var(--on-primary-color) 20%, transparent)", 1),
                        ))
    # The verified badge.
    for rel, text in VERIFIED_BADGE_SHAPE:
        tree.expect(rel, text)
    for rel, old, new in VERIFIED_BADGE:
        tree.replace(rel, old, new)


# --- birthdays -----------------------------------------------------------------
#
# The banner above the chat list when contacts have a birthday today. Pluma
# sells no Premium and has no gifts (help.getAppConfig sets
# premium_purchase_blocked): upstream would hide the banner, and its tap leads
# to a gift. Pluma shows it and its tap opens the chat (the owner's decision,
# task 020 of the server repository); when it shows, how it looks and how it
# closes stay as upstream has them.

BIRTHDAYS = "src/components/sidebarLeft/birthdaySuggestions.tsx"

# The strings the banner and its list take where upstream's offer a gift:
# entries of lang.ts, the English that every language pack falls back to.
BIRTHDAY_STRINGS = (
    "  'SendMessageTitle': 'Send message',\n",
    "  'Suggestion.BirthdayContacts.Today': 'Birthday today',\n",
)


def birthday_banner(tree):
    """The banner of contacts' birthdays shows without Premium for sale. Its
    tap opens the chat with the contact or, when several have a birthday
    today, the list of them, where the one picked opens their chat. It
    offers no gift: not in its subtitle, not in the toast after closing it."""
    rel = BIRTHDAYS
    for s in BIRTHDAY_STRINGS:
        tree.expect("src/lang.ts", s)
    tree.expect("src/components/popups/pickUser.tsx",
                "export default function showPickUserPopup(options: PopupPickUserOptions) {\n")
    tree.expect("src/lib/appImManager.ts",
                "  public async setPeer(options: Partial<ChatSetInnerPeerOptions> = {}, animate?: boolean): Promise<boolean> {\n")

    tree.replace(rel,
                 "import showSendGiftPicker from '@components/popups/sendGiftPicker';\n"
                 "import showSendGiftPopup from '@components/popups/sendGift';\n",
                 "import showPickUserPopup from '@components/popups/pickUser';\n")
    tree.replace(rel, "import {toastNew} from '@components/toast';\n", "")
    tree.replace(rel, "import {i18n} from '@lib/langPack';\n",
                 "import appImManager from '@lib/appImManager';\n"
                 "import {i18n} from '@lib/langPack';\n")
    tree.replace(rel, "import {useAppState} from '@stores/appState';\n", "")

    # The tap: the chat, not a gift.
    tree.replace(rel,
                 "  const nearbyContacts = createMemo(() => [\n"
                 "    ...props.state.today,\n"
                 "    ...props.state.yesterday,\n"
                 "    ...props.state.tomorrow\n"
                 "  ]);\n"
                 "  const birthdayPeerIds = createMemo(() => new Set(nearbyContacts().map(({peerId}) => peerId)));\n"
                 "  const yesterdayPeerIds = createMemo(() => new Set(props.state.yesterday.map(({peerId}) => peerId)));\n"
                 "  const todayPeerIds = createMemo(() => new Set(props.state.today.map(({peerId}) => peerId)));\n"
                 "\n"
                 "  const openGift = (peerId: PeerId) => {\n"
                 "    showSendGiftPopup({peerId, birthday: birthdayPeerIds().has(peerId)});\n"
                 "  };\n"
                 "\n"
                 "  const onClick = () => {\n"
                 "    if(contacts().length === 1) {\n"
                 "      openGift(contacts()[0].peerId);\n"
                 "      return;\n"
                 "    }\n"
                 "\n"
                 "    showSendGiftPicker({\n"
                 "      prependPeerIds: nearbyContacts().map(({peerId}) => peerId),\n"
                 "      getSubtitleForElement: (peerId) => {\n"
                 "        const key = todayPeerIds().has(peerId) ? 'Suggestion.BirthdayContacts.Today' :\n"
                 "          yesterdayPeerIds().has(peerId) ? 'Suggestion.BirthdayContacts.Yesterday' :\n"
                 "          birthdayPeerIds().has(peerId) ? 'Suggestion.BirthdayContacts.Tomorrow' : undefined;\n"
                 "        return key ? i18n(key) : undefined;\n"
                 "      },\n"
                 "      onSelect: ([{peerId}]) => openGift(peerId)\n"
                 "    });\n"
                 "  };\n",
                 "  // pluma: Pluma has no gifts. The banner (\"Send message\" under the\n"
                 "  // title) opens the chat with the contact or, when several have a\n"
                 "  // birthday today, the list of them, where the one picked opens their chat,\n"
                 "  // as a tap in the chat list opens it (setPeer, appDialogsManager).\n"
                 "  const openChat = (peerId: PeerId) => {\n"
                 "    appImManager.setPeer({peerId});\n"
                 "  };\n"
                 "\n"
                 "  const onClick = () => {\n"
                 "    if(contacts().length === 1) {\n"
                 "      openChat(contacts()[0].peerId);\n"
                 "      return;\n"
                 "    }\n"
                 "\n"
                 "    // Taken now: the list loads them a tick later, when a close or the\n"
                 "    // midnight refresh may have taken the banner's state away.\n"
                 "    const todayPeerIds = contacts().map(({peerId}) => peerId);\n"
                 "    showPickUserPopup({\n"
                 "      titleLangKey: 'SendMessageTitle',\n"
                 "      peerType: ['custom'],\n"
                 "      getMoreCustom: async() => ({result: todayPeerIds, isEnd: true}),\n"
                 "      getSubtitleForElement: () => i18n('Suggestion.BirthdayContacts.Today'),\n"
                 "      noSearch: true,\n"
                 "      onSelect: ([{peerId}]) => openChat(peerId)\n"
                 "    });\n"
                 "  };\n")
    tree.replace(rel,
                 "          <PendingSuggestion.Subtitle>{i18n('Suggestion.BirthdayContacts.Subtitle')}"
                 "</PendingSuggestion.Subtitle>\n",
                 "          <PendingSuggestion.Subtitle>{i18n('SendMessageTitle')}</PendingSuggestion.Subtitle>\n")

    # Shown whether or not Premium is for sale: the Premium gate goes, and
    # with it the effect that followed it, now a load on mount (an effect that
    # reads no signal runs once, as onMount does). No gift options loaded
    # ahead for the tap, no toast that points to gifts in Settings.
    tree.replace(rel,
                 "import {createEffect, createMemo, createResource, createSignal, onCleanup, onMount, Show} from 'solid-js';\n",
                 "import {createMemo, createResource, createSignal, onCleanup, onMount, Show} from 'solid-js';\n")
    tree.replace(rel, "  const [{appConfig}] = useAppState();\n", "")
    tree.replace(rel,
                 "  const canLoadBirthdayContacts = () => !appConfig.premium_purchase_blocked;\n"
                 "  const canShowBirthdayContacts = () => (\n"
                 "    canLoadBirthdayContacts() &&\n"
                 "    promoDataLoaded() &&\n",
                 "  // pluma: whether Premium is for sale does not matter: the banner leads\n"
                 "  // to the chat, not to a gift.\n"
                 "  const canShowBirthdayContacts = () => (\n"
                 "    promoDataLoaded() &&\n")
    tree.replace(rel,
                 "    if(canLoadBirthdayContacts()) void loadContactBirthdays(true);\n",
                 "    void loadContactBirthdays(true);\n")
    tree.replace(rel,
                 "    if(canLoadBirthdayContacts()) {\n"
                 "      void loadContactBirthdays();\n"
                 "    }\n",
                 "    void loadContactBirthdays();\n")
    tree.replace(rel,
                 "  createEffect(() => {\n"
                 "    if(!canLoadBirthdayContacts()) {\n"
                 "      ++contactBirthdaysRequest;\n"
                 "      setContactBirthdays(undefined);\n"
                 "      return;\n"
                 "    }\n"
                 "\n"
                 "    void loadContactBirthdays();\n"
                 "  });\n",
                 "  // pluma: no Premium gate to follow: loaded once, and again at midnight.\n"
                 "  onMount(() => {\n"
                 "    void loadContactBirthdays();\n"
                 "  });\n")
    tree.replace(rel,
                 "  createEffect(() => {\n"
                 "    if(canShowBirthdayContacts() && contactBirthdays()?.today.length) {\n"
                 "      void rootScope.managers.appGiftsManager.getStarGiftOptions().catch(() => {});\n"
                 "    }\n"
                 "  });\n"
                 "\n",
                 "  // pluma: no gift options to load ahead for the banner's tap.\n"
                 "\n")
    tree.replace(rel, "    toastNew({langPackKey: 'Suggestion.BirthdayContacts.Dismissed'});\n",
                 "    // pluma: no toast that a gift can be sent later in Settings.\n")


PROFILE = "src/components/peerProfile.tsx"


def birthday_row(tree):
    """The Birthday row of a profile offers a gift on the contact's birthday
    only while Premium can be bought, as the chat's own gift entry
    (Chat.canGiftPremium) and the Android app's profile (ProfileActivity
    containsGift) do. Pluma has no gifts, so the row copies the date then, as
    on any other day. The birthday banner leads to that profile in two taps."""
    tree.replace(PROFILE,
                 "PeerProfile.Birthday = () => {\n"
                 "  const context = useContext(PeerProfileContext);\n",
                 "PeerProfile.Birthday = () => {\n"
                 "  const context = useContext(PeerProfileContext);\n"
                 "  const appConfig = useAppConfig();\n")
    tree.replace(PROFILE,
                 "    if(isToday()) {\n"
                 "      return () => showSendGiftPopup({\n",
                 "    // pluma: no gift while Premium cannot be bought.\n"
                 "    if(isToday() && !appConfig.premium_purchase_blocked) {\n"
                 "      return () => showSendGiftPopup({\n")


SAVED_TAGS = "src/lib/appManagers/utils/reactions/savedTagsAvailable.ts"
SAVED_TAGS_IMPORT = "import savedTagsAvailable from '@appManagers/utils/reactions/savedTagsAvailable';\n"
CONTEXT_MENU = "src/components/chat/contextMenu.ts"
BUBBLES = "src/components/chat/bubbles.ts"
TOPBAR_SEARCH = "src/components/chat/topbarSearch.tsx"
REACTIONS_MENU = "src/components/chat/reactionsMenu.ts"
# The files of the tag gates, the only ones that call savedTagsAvailable,
# and the import each adds to (they open the popup through hotReloadGuard).
_GUARD_WITH_PROVIDER = "import SolidJSHotReloadGuardProvider, {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';\n"
_GUARD = "import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';\n"
SAVED_TAG_GATES = {CONTEXT_MENU: _GUARD_WITH_PROVIDER, BUBBLES: _GUARD_WITH_PROVIDER, TOPBAR_SEARCH: _GUARD, REACTIONS_MENU: _GUARD}


def saved_tags(tree):
    """Tags of Saved Messages (reactions in the chat with oneself, a filter of
    its search) are open to every user: Pluma sells no Premium, and its
    server serves the tags (messages.getSavedReactionTags,
    updateSavedReactionTag, messages.search with saved_reaction) to everyone.
    Upstream sends a user without Premium to the Premium popup at each place
    a tag is put, opened, filtered by or renamed. Those places, and only
    those, ask savedTagsAvailable() instead of the user's Premium; every other
    Premium feature stays behind rootScope.premium. How many tags a message
    takes is the limit of reactions (appReactionsManager.sendReaction,
    apiManager.getLimit('reactions')), which the server's appConfig sets:
    reactions_user_max_default for a user without Premium."""
    if (tree.root / SAVED_TAGS).exists():
        raise PatchError(f"{SAVED_TAGS}: upstream ships one now; review what it does")
    tree.write(SAVED_TAGS,
               "// pluma: tags of Saved Messages are open to every user. Pluma sells no\n"
               "// Premium, and its server serves the tags to everyone. Only the tag gates\n"
               "// ask this; every other Premium feature stays behind rootScope.premium.\n"
               "export default function savedTagsAvailable() {\n"
               "  return true;\n"
               "}\n")
    for rel, guard in SAVED_TAG_GATES.items():
        tree.replace(rel, guard, guard + SAVED_TAGS_IMPORT)
    # How many tags a message takes: the server's limit, none of the client's.
    tree.expect("src/lib/appManagers/apiManagerMethods.ts",
                "        reactions: ['reactions_user_max_default', 'reactions_user_max_premium'],\n")
    tree.expect("src/lib/appManagers/appReactionsManager.ts", "      this.apiManager.getLimit('reactions'),\n")

    # A right click on a tag opens its menu (filter by it, rename it).
    tree.replace(CONTEXT_MENU,
                 "      if(this.isTag && !rootScope.premium) {\n"
                 "        hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n",
                 "      if(this.isTag && !savedTagsAvailable()) {\n"
                 "        hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n")
    # A tag picked in the reactions of the context menu is put on the message.
    tree.replace(CONTEXT_MENU,
                 "          if(!rootScope.premium && tags) {\n"
                 "            hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n",
                 "          if(!savedTagsAvailable() && tags) {\n"
                 "            hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n")
    # A click on a tag of a message filters the chat by it.
    tree.replace(BUBBLES,
                 "      if(reactionsElement.getType() === ReactionLayoutType.Tag) {\n"
                 "        if(!rootScope.premium) {\n"
                 "          hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n",
                 "      if(reactionsElement.getType() === ReactionLayoutType.Tag) {\n"
                 "        if(!savedTagsAvailable()) {\n"
                 "          hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n")
    # The tags above the search of Saved Messages: not locked, no "Unlock"
    # tag, and a click filters by the tag. The file asked Premium for nothing
    # else.
    tree.replace(TOPBAR_SEARCH, "import usePremium from '@stores/premium';\n", "")
    tree.replace(TOPBAR_SEARCH, "  const isPremium = usePremium();\n", "")
    tree.replace(TOPBAR_SEARCH,
                 "    const premium = isPremium();\n"
                 "    element.classList.toggle('is-locked', !premium);\n",
                 "    const premium = savedTagsAvailable();\n"
                 "    element.classList.toggle('is-locked', !premium);\n")
    tree.replace(TOPBAR_SEARCH,
                 "      if(!isPremium()) {\n"
                 "        hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n",
                 "      if(!savedTagsAvailable()) {\n"
                 "        hotReloadGuard.showPremiumPopup({feature: 'saved_tags'});\n")
    # The hint above the tags of the reactions menu: what tags are for, not
    # the offer of Premium.
    tree.replace(REACTIONS_MENU,
                 "        rootScope.premium ? 'Reactions.Tag.Description' : 'Reactions.Tag.PremiumHint',\n",
                 "        savedTagsAvailable() ? 'Reactions.Tag.Description' : 'Reactions.Tag.PremiumHint',\n")


# --- premium stickers ---------------------------------------------------------
#
# A premium sticker (a document with video_thumbs, getStickerEffectThumb) is
# sent and played by every user, as with Premium in Telegram (task 058 of the
# server repository): Pluma sells no Premium and the owner reported the gate as
# a defect. premium_purchase_blocked, which the server sends, even hides such
# stickers from the sets (tabs/stickers.ts, isPremiumFeaturesHidden). The
# recipient plays the effect from the document alone (wrappers/sticker.ts:742,
# unless the server sends nopremium, which Pluma's does not). Only the places
# below ask premiumStickersAvailable(); the Premium effects of the send menu
# and custom emoji stay as they are.

PREMIUM_STICKERS = "src/lib/appManagers/utils/stickers/premiumStickersAvailable.ts"
PREMIUM_STICKERS_IMPORT = "import premiumStickersAvailable from '@appManagers/utils/stickers/premiumStickersAvailable';\n"
EFFECT_THUMB_IMPORT = "import getStickerEffectThumb from '@appManagers/utils/stickers/getStickerEffectThumb';\n"
# (file, upstream, Pluma)
PREMIUM_STICKER_GATES = (
    # Sending from the panel, the suggestions and a message: the Premium popup.
    ("src/components/chat/input.ts",
     "    if(document.sticker && getStickerEffectThumb(document) && !rootScope.premium && !ignoreNoPremium) {\n",
     "    if(document.sticker && getStickerEffectThumb(document) && !premiumStickersAvailable() && !rootScope.premium && !ignoreNoPremium) {\n"),
    # A forward: the local copy without the effect.
    ("src/lib/appManagers/appMessagesManager.ts",
     "        if(document.sticker && !this.rootScope.premium) {\n",
     "        if(document.sticker && !premiumStickersAvailable() && !this.rootScope.premium) {\n"),
    # The sets of the panel leave them out while Premium cannot be bought.
    ("src/components/emoticonsDropdown/tabs/stickers.ts",
     "        if(isPremiumFeaturesHidden && getStickerEffectThumb(document)) {\n",
     "        if(isPremiumFeaturesHidden && !premiumStickersAvailable() && getStickerEffectThumb(document)) {\n"),
    # Stickers found for an emoji.
    ("src/lib/appManagers/appStickersManager.ts",
     "        (excludePremiumEffectStickers && !this.rootScope.premium && getStickerEffectThumb(sticker))) {\n",
     "        (excludePremiumEffectStickers && !premiumStickersAvailable() && !this.rootScope.premium && getStickerEffectThumb(sticker))) {\n"),
    # The lock on them.
    ("src/components/wrappers/sticker.ts",
     "  const willHaveLock = effectThumb && withLock;\n",
     "  const willHaveLock = effectThumb && withLock && !premiumStickersAvailable();\n"),
)


def premium_stickers(tree):
    """Premium stickers for every user, as with Premium; see the note above."""
    if (tree.root / PREMIUM_STICKERS).exists():
        raise PatchError(f"{PREMIUM_STICKERS}: upstream ships one now; review what it does")
    tree.write(PREMIUM_STICKERS,
               "// pluma: premium stickers are open to every user. Pluma sells no Premium.\n"
               "// Only the gates of premium stickers ask this; everything else stays\n"
               "// behind rootScope.premium.\n"
               "export default function premiumStickersAvailable() {\n"
               "  return true;\n"
               "}\n")
    for rel, old, new in PREMIUM_STICKER_GATES:
        tree.replace(rel, EFFECT_THUMB_IMPORT, EFFECT_THUMB_IMPORT + PREMIUM_STICKERS_IMPORT)
        tree.replace(rel, old, new)


def verify_premium_stickers(tree, sources):
    if "export default function premiumStickersAvailable() {\n  return true;\n}\n" not in tree.read(PREMIUM_STICKERS):
        raise PatchError(f"{PREMIUM_STICKERS}: premiumStickersAvailable() does not return true")
    gates = {rel for rel, _, _ in PREMIUM_STICKER_GATES}
    for rel, text in sources.items():
        if rel != PREMIUM_STICKERS and rel not in gates and "premiumStickersAvailable" in text:
            raise PatchError(f"{rel}: asks premiumStickersAvailable, which only the gates of premium stickers may")
    for rel, old, new in PREMIUM_STICKER_GATES:
        text = sources[rel]
        if old in text or new not in text or text.count(PREMIUM_STICKERS_IMPORT) != 1:
            raise PatchError(f"{rel}: a gate of premium stickers still asks Premium")


# --- links -----------------------------------------------------------------------
#
# pluma.chat is Pluma's link host, as t.me is Telegram's (task 026 of the
# server repository): the server gives its invite links and me_url_prefix on
# it. The client opens pluma.chat links inside the app as it opens t.me ones,
# and the links it makes itself for the user to copy, share, see or scan are
# pluma.chat ones. Web K ignores me_url_prefix and builds them from literals.
# t.me, telegram.me and their subdomains stay internal hosts, as upstream has
# them.

LINK_HOST = "pluma.chat"
LINK_HOST_MATCH = "src/lib/richTextProcessor/matchTelegramUrlHost.ts"
# The pages of the site pluma.chat itself: its root and the first segments
# of its paths. Such a link opens in the browser as any site's does, not as a
# username; the same list in every client (task 026 of the server repository).
LINK_SITE_PATHS = ("iphone", "ipad", "android", "mac", "windows", "linux", "web", "pero", "app", "en", "dl",
                   "ios", "collect", "assets", "_l", ".well-known",
                   "favicon.svg", "og.png", "apple-touch-icon.png", "404.html", "progress.json")
LINK_SITE_PATHS_TS = ("const PLUMA_SITE_PATHS = new Set([" + ", ".join(f"'{p}'" for p in LINK_SITE_PATHS)
                      + "]);\n")
LINK_SITE_CHECK = ("  if(matchUrlHost(url, [PLUMA_LINK_HOST])?.subdomain === '') {\n"
                   "    // pluma: the site's own pages (its root, its sections, its files) open in the browser\n"
                   "    const first = url.pathname.split('/')[1].toLowerCase();\n"
                   "    if(!first || PLUMA_SITE_PATHS.has(first)) {\n"
                   "      return;\n"
                   "    }\n"
                   "\n"
                   "    return {prefix: undefined};\n"
                   "  }\n")

# The links the client makes: (file, text, occurrences); the t.me/ in the
# text becomes pluma.chat/.
LINK_BUILDERS = (
    # The profile's username and t.me links (Settings, the chat's info).
    ("src/helpers/copyContact.ts", "export const T_ME = 'https://t.me/';\n", 1),
    # Message links: Copy Link of the context menu and of the forward popup.
    (CONTEXT_MENU, "    let url = 'https://t.me/';\n", 1),
    ("src/components/popups/forward.tsx", "    let url = 'https://t.me/';\n", 1),
    # The link row of a group's or channel's info (and of a topic's).
    (PROFILE, "      let url = 't.me/';\n", 1),
    (PROFILE, "        url: 't.me/' + usernames[0],\n", 1),
    # QR codes of the My QR code popup: username, phone, channel.
    ("src/helpers/qrCode/paintQrCode.ts", "  return `https://t.me/${username}`;\n", 1),
    ("src/components/popups/myQrCode.tsx", "    return `https://t.me/c/${peerId.toChatId()}`;\n", 1),
    ("src/components/popups/myQrCode/link.ts", "  return `https://t.me/+${phone}`;\n", 1),
    # The links of a Business account, shown and copied.
    ("src/components/sidebarLeft/tabs/businessChatLinks.tsx", "copyLink('https://t.me/' + path)", 1),
    ("src/components/sidebarLeft/tabs/businessChatLinks.tsx", "a.textContent = 't.me/' + path;", 1),
    # Stories, story albums and gift collections of a profile.
    ("src/lib/appManagers/utils/stories/storyLink.ts", "  return `https://t.me/${username}/s/${storyId}`;\n", 1),
    ("src/components/stories/profileList.tsx", "copyTextToClipboard(`https://t.me/${username}/a/${id}`);", 1),
    ("src/components/stargifts/profileList.tsx", "copyTextToClipboard(`https://t.me/${username}/c/${id}`)", 1),
    # Sticker and emoji sets.
    ("src/components/popups/stickers.tsx", "const prefix = `https://t.me/${isEmojis ? 'addemoji' : 'addstickers'}/`;", 1),
    # A public chat's link as an invite link row, and the prefix of the
    # public link field of a group or channel.
    ("src/components/sidebarRight/tabs/chatInviteLinkShared.ts",
     "this.setUrl(isUsername ? 't.me/' + username : chatInvite.link);", 1),
    ("src/components/sidebarRight/tabs/chatType.tsx", "    const placeholder = 't.me/';\n", 1),
    # The recent actions of a chat: its public link changed (shown, linked
    # and copied).
    ("src/components/chat/bubbleParts/adminLogsResolver/index.tsx", "t.me/${action.", 4),
    # The share link of a channel's live stream.
    ("src/lib/rtmp/url.ts", "`https://t.me/${username}?livestream`", 1),
    ("src/lib/rtmp/url.ts", "`https://t.me/c/${chat.id}?livestream`", 1),
    # The channel post of a giveaway in a transaction.
    ("src/components/popups/starsPay.tsx", "`https://t.me/c/${peerId.toChatId()}/${serverMsgId}`", 1),
    # The link of a new bot, under its username.
    ("src/components/popups/createBot/CreateBotPopup.tsx", "                  t.me/{fullUsername()}\n", 1),
    # The built-in English strings that name the public link's form.
    ("src/lang.ts", "'Reserve up to %d t.me/username links'", 1),
    ("src/lang.ts", "'Public links such as t.me/title'", 1),
)

# The Telegram link hosts left in the code (comments aside), by file: the
# number of t.me, telegram.me and telegram.dog in each. A new one upstream
# stops the patch until someone decides whether it is a link the client
# makes (LINK_BUILDERS) or one of these.
LINK_KEEP = {
    # The host list itself: t.me and telegram.me stay internal.
    LINK_HOST_MATCH: 2,
    # Turned back into an in-app route at once (wrapUrl), never shown: a
    # mention, a topic's anchor, a link a mini app asks to open.
    "src/lib/richTextProcessor/wrapRichText.ts": 1,
    "src/lib/richTextProcessor/wrapTopicThreadAnchor.ts": 1,
    "src/helpers/getWebViewTgLink.ts": 1,
    "src/components/popups/premium.tsx": 1,
    "src/components/stories/viewer.tsx": 1,
    # The base a relative link is parsed against, for its scheme.
    "src/lib/appManagers/utils/richMessage/validateRichMessage.ts": 1,
    # Mini apps and widgets: their API is Telegram's as window.Telegram is
    # (openTelegramLink takes these hosts), and a TON Connect link is told by
    # it; the wallet is not released (lib/wallet/release.ts) and the server
    # does not serve it.
    "src/vendor/widget-sandbox/src/sandbox/globals.ts": 4,
    "src/vendor/widget-sandbox/src/shared/sdk-policy.ts": 3,
    "src/lib/wallet/tonConnectWire.ts": 1,
    # Telegram's own: gift codes, NFT gifts, styles, BotFather, its tips
    # channel and its account (frozen accounts).
    "src/lang.ts": 2,
    "src/components/popups/giftLink.tsx": 2,
    "src/components/popups/starGiftInfo.tsx": 2,
    "src/components/stargifts/stargiftsGrid.tsx": 2,
    "src/components/premium/promoSlide.tsx": 1,
    "src/components/popups/starsPay.tsx": 1,
    "src/components/popups/aiEditorPopup/styleTab.tsx": 1,
    "src/components/sidebarRight/tabs/editBot.tsx": 1,
    "src/components/popups/frozen.tsx": 1,
    # The popup sandbox's sample data (a development page).
    "src/components/popupSandbox/fixtures.ts": 1,
    "src/components/popupSandbox/mockManagers.ts": 1,
    "src/components/popupSandbox/stories/calls.ts": 3,
    "src/components/popupSandbox/stories/chat.ts": 2,
    "src/components/popupSandbox/stories/pickers.ts": 1,
    "src/components/popupSandbox/stories/walletTonConnect.ts": 1,
    "src/components/popupSandbox/stories/featureDetails.ts": 1,
}
_TELEGRAM_LINK_HOST = re.compile(r"(?<![\w.-])(?:t|telegram)\.(?:me|dog)(?![\w-])")

# The telegram.org hosts left in the code (comments aside), by file. A new
# one upstream stops the patch until someone decides whether the user can
# reach it: the links that lead to Telegram's services are taken away (the
# FAQ of help_section); these stay.
SITE_KEEP = {
    # Terms, privacy and ad policies of Stars, gifts, mini apps and bots, in
    # the built-in English strings.
    "src/lang.ts": 17,
    "src/components/popups/starGiftInfo.tsx": 1,
    "src/helpers/getBotPrivacyPolicy.ts": 1,
    # The switch to Web A and the choice made for it: on Telegram's own
    # domains only, and MAIN_DOMAINS is empty here.
    "src/components/sidebarLeft/index.ts": 1,
    "src/index.ts": 1,
    # The wallet's proof of ownership, which names a domain and goes nowhere;
    # the wallet is not released (lib/wallet/release.ts).
    "src/lib/wallet/tonConnectWire.ts": 1,
    "src/lib/wallet/walletSession.ts": 2,
    # Sample data of the development pages.
    "src/components/bubbleSandbox/states.ts": 1,
    "src/components/chat/inputEditor/testData.ts": 8,
    "src/components/popupSandbox/fixtures.ts": 3,
    "src/components/popupSandbox/stories/misc.ts": 3,
    "src/components/popupSandbox/stories/pickers.ts": 2,
    "src/components/popupSandbox/stories/richEditor.ts": 1,
    "src/components/popupSandbox/stories/walletTonConnect.ts": 1,
}
_TELEGRAM_SITE = re.compile(r"(?<![\w-])(?:[\w-]+\.)*telegram\.org(?![\w-])")

# Links to Telegram's site that an ordinary screen shows: Telegram's apps on
# the chat list of an account with no contacts, "Learn More" of the chat
# automation tab, which the Settings search opens, and the apps a message or
# a video the browser cannot show sends the user to (chat/bubbles.ts,
# messageForReply.ts, messageActionTextNewUnsafe.ts, mediaViewer/base.ts):
# Pluma's site there, where its apps are, as the Android patch has it for
# telegram.org/dl and the server's language packs for getdesktop.telegram.org
# (clientLinks of pkg/langpack). Applied before rebrand renames the word in
# the strings: (file, text, replacement).
_UNSUPPORTED = "'__This message is currently not supported on Telegram Web. Try "
_UNPLAYABLE = "'__Unfortunately, this video can\\'t be played on Telegram Web. Try opening it with our "
TELEGRAM_SITE_EDITS = (
    *(("src/lang.ts", f"  '{key}': {start}{old}{end}',\n", f"  '{key}': {start}{new}{end}',\n")
      for key, start, old, new, end in (
          ("Message.Unsupported.Desktop", _UNSUPPORTED, "[getdesktop.telegram.org](https://getdesktop.telegram.org/)",
           "[pluma.chat](https://pluma.chat/)", "__"),
          ("Message.Unsupported.Mobile", _UNSUPPORTED, "[telegram.org/dl](https://telegram.org/dl/)",
           "[pluma.chat](https://pluma.chat/)", "__"),
          ("Video.Unsupported.Desktop", _UNPLAYABLE, "[desktop app](https://getdesktop.telegram.org/)",
           "[desktop app](https://pluma.chat/)", " instead.__"),
          ("Video.Unsupported.Mobile", _UNPLAYABLE, "[mobile app](https://telegram.org/dl/)",
           "[mobile app](https://pluma.chat/)", " instead.__"),
      )),
    ("src/lang.ts",
     "'ChatList.Main.EmptyPlaceholder.SubtitleNoContacts': 'Use Telegram app on your "
     "[Android](https://telegram.org/android) or [iOS](https://telegram.org/dl/ios) device to sync your contacts',\n",
     "'ChatList.Main.EmptyPlaceholder.SubtitleNoContacts': 'Use Telegram app on your "
     "Android or iOS device to sync your contacts',\n"),
    ("src/lang.ts",
     "'ChatAutomation.HeroDescription': 'Add a bot to your account to help you automatically process and respond "
     "to the messages you receive. [Learn More >]()',\n",
     "'ChatAutomation.HeroDescription': 'Add a bot to your account to help you automatically process and respond "
     "to the messages you receive.',\n"),
    ("src/components/sidebarLeft/tabs/chatAutomation.tsx",
     "  const learnMoreAnchor = document.createElement('a');\n"
     "  learnMoreAnchor.href = 'https://telegram.org';\n"
     "  learnMoreAnchor.target = '_blank';\n"
     "  learnMoreAnchor.rel = 'noopener noreferrer';\n\n",
     ""),
    ("src/components/sidebarLeft/tabs/chatAutomation.tsx",
     "{i18n('ChatAutomation.HeroDescription', [learnMoreAnchor])}",
     "{i18n('ChatAutomation.HeroDescription')}"),
)


def link_host(tree):
    # The host is Pluma's own, as t.me is Telegram's: the host itself only,
    # since its subdomains (web.pluma.chat) are sites, not the usernames that
    # durov.t.me spells.
    tree.replace(LINK_HOST_MATCH, "export const TELESCOPE_LINK_HOST = 'telesco.pe';\n",
                 "export const TELESCOPE_LINK_HOST = 'telesco.pe';\n"
                 "// pluma: Pluma's link host, as t.me is Telegram's, and the paths of its site.\n"
                 f"export const PLUMA_LINK_HOST = '{LINK_HOST}';\n"
                 + LINK_SITE_PATHS_TS)
    tree.expect(LINK_HOST_MATCH, "const TELEGRAM_LINK_HOSTS = ['t.me', 'telegram.me'];\n")
    tree.replace(LINK_HOST_MATCH,
                 "export default function matchTelegramUrlHost(url: URL): {prefix?: string} | undefined {\n"
                 "  const match = matchUrlHost(url, TELEGRAM_LINK_HOSTS);\n",
                 "export default function matchTelegramUrlHost(url: URL): {prefix?: string} | undefined {\n"
                 "  // pluma: the exact host, never a subdomain, which is a site, not a user\n"
                 + LINK_SITE_CHECK +
                 "\n"
                 "  const match = matchUrlHost(url, TELEGRAM_LINK_HOSTS);\n")
    # Every Telegram link host the app knows goes through it: wrapUrl (links
    # in messages, appImManager.openUrl, #?tgaddr=) and the anchors' handlers.
    for rel in ("src/lib/richTextProcessor/wrapUrl.ts", "src/helpers/addAnchorListener.ts"):
        tree.expect(rel, "matchTelegramUrlHost(")

    for rel, text, count in LINK_BUILDERS:
        tree.replace(rel, text, text.replace("t.me/", f"{LINK_HOST}/"), count)
    # The link row of a private group's or channel's info shows its invite
    # link from the point where t.me/ starts, which a pluma.chat link has
    # not (indexOf -1: the last character only).
    tree.replace(PROFILE,
                 "        url: exportedInvite.link.slice(exportedInvite.link.indexOf('t.me/'))\n",
                 "        // pluma: the link as the server made it, without the scheme\n"
                 "        url: exportedInvite.link.replace(/^https?:\\/\\//, '')\n")


def server_ws_url_body(c):
    """The body of constructTelegramWebSocketUrl: the path to the server the
    worker chose (pathSelector.ts, W-087 of the server repository's
    clients/patches/web.md) among the build's (server_ws_paths)."""
    return ("  if(!import.meta.env.VITE_MTPROTO_HAS_WS) {\n"
            "    return;\n"
            "  }\n"
            "\n"
            "  // pluma: every datacenter, connection type and mode (test, premium) is\n"
            "  // the one Pluma server, by the path to it this worker chose\n"
            "  // (pathSelector.ts).\n"
            "  assertValidDcId(_dcId);\n"
            "  return plumaPaths.url(PLUMA_SERVER_PATH, PLUMA_EDGE_PATHS);")


def server_ws_paths(c):
    """The paths to the server the build carries, the only URLs it connects
    to: the server's own and its edges' by their hosts (W-086, W-087). They
    stand before constructTelegramWebSocketUrl."""
    text = ("// pluma: the paths to the server this build knows, the only URLs it connects\n"
            "// to: the server's own and its edges' (a CDN, a node in another country:\n"
            "// ADR 0072 of the server repository) by their hosts.\n"
            f"export const PLUMA_SERVER_PATH = '{c.server_url}';\n")
    if c.edge_ws_urls:
        text += ("export const PLUMA_EDGE_PATHS = new Map<string, string>([\n"
                 + ",\n".join(f"  ['{edge_host(url)}', '{url}']" for url in c.edge_ws_urls)
                 + "\n]);\n")
    else:
        text += "export const PLUMA_EDGE_PATHS = new Map<string, string>();\n"
    return text + "\n"


def verify_server_ws_url(dc, c):
    """The server's URL and the edges' are the only ones, each once, and the
    client connects by the path the worker chose among them."""
    urls = re.findall(r"['`](wss?://[^'`]*)['`]", dc)
    if sorted(urls) != sorted([c.server_url] + c.edge_ws_urls) or len(re.findall(r"['`]wss?://", dc)) != len(urls):
        raise PatchError(f"dcConfigurator.ts: the WebSocket URLs are {urls}, "
                         f"expected the server's and the edges' {[c.server_url] + c.edge_ws_urls}")
    if dc.count(server_ws_paths(c)) != 1:
        raise PatchError("dcConfigurator.ts: the paths to the server are not the build's server URL and edges")
    if dc.count("\n  return plumaPaths.url(PLUMA_SERVER_PATH, PLUMA_EDGE_PATHS);\n}\n") != 1 or dc.count(PATHS_IMPORT) != 1:
        raise PatchError("dcConfigurator.ts: the client does not connect by the path the worker chose")
    if re.search(r"\blocation\.", dc):
        raise PatchError("dcConfigurator.ts: picks a URL by the page's address; pathSelector.ts does")


def patch(tree, c):
    # The upstream is the one upstream.env describes: the schema layer the
    # server speaks (ADR 0045), the version, and the toolchain the CI installs.
    layers = re.findall(r'"layer":(\d+)', tree.read("src/lib/mtproto/schema.ts"))
    if layers != [str(c.layer)]:
        raise PatchError(f"src/lib/mtproto/schema.ts: layer {', '.join(layers) or 'missing'}, "
                         f"the server speaks {c.layer} (UPSTREAM_LAYER)")
    version = tree.read("public/version").strip()
    if version != f"{c.version} ({c.build})":
        raise PatchError(f"public/version: {version!r}, upstream.env says {c.version} ({c.build})")
    package = json.loads(tree.read("package.json"))
    if package.get("packageManager") != f"pnpm@{c.pnpm}":
        raise PatchError(f"package.json: packageManager {package.get('packageManager')!r}, "
                         f"upstream.env pins pnpm@{c.pnpm}")
    engines = package.get("engines", {}).get("node", "")
    if not node_satisfies(c.node, engines):
        raise PatchError(f"package.json: engines.node {engines!r} does not accept NODE_VERSION {c.node}")
    # The build flags of the MTProto transports are the ones the patch
    # decides on (below) or leaves to upstream.
    used = {}
    for rel in tree.sources():
        for name in re.findall(r"import\.meta\.env\.(VITE_MTPROTO_\w+)", tree.read(rel)):
            used.setdefault(name, rel)
    known = set(TRANSPORT_FLAGS) | set(UPSTREAM_FLAGS)
    for name, rel in sorted(used.items()):
        if name not in known:
            raise PatchError(f"{rel}: the build flag {name} is new to the patch; decide what it must be")
    if set(used) != known:
        raise PatchError(f"src: the build flags {sorted(known - set(used))} are not used any more; "
                         "review the transport flags of the patch")

    # The server: one WebSocket URL for every datacenter, connection type
    # (client, download, upload) and mode (test, premium), the path to it the
    # worker chose among the build's (paths, below).
    dc = "src/lib/mtproto/dcConfigurator.ts"
    tree.replace_body(dc,
                      "export function constructTelegramWebSocketUrl(_dcId: DcId, connectionType: ConnectionType, premium?: boolean) {\n",
                      "\n}\n",
                      server_ws_url_body(c),
                      must_contain=(".web.telegram.org/${path}",))
    tree.replace(dc, "export function constructTelegramWebSocketUrl(",
                 server_ws_paths(c) + "export function constructTelegramWebSocketUrl(")
    tree.replace(dc, "import isValidDcId from '@lib/mtproto/isValidDcId';\n",
                 "import isValidDcId from '@lib/mtproto/isValidDcId';\n" + PATHS_IMPORT)
    tree.replace(dc,
                 "// A dcId can arrive from the service worker's `stream/` route, i.e. from a URL any page\n"
                 "// can craft: interpolated unchecked it turns the endpoint into an attacker-chosen host\n"
                 "// (`1.evil.com/` -> wss://kws1.evil.com/-1.web.telegram.org/apiws). Telegram has exactly\n"
                 "// five DCs, so validate here, before the value can reach a URL or a storage key.\n",
                 "// A dcId can arrive from the service worker's `stream/` route, i.e. from a URL any page\n"
                 "// can craft. Telegram has exactly five DCs, so validate here, before the value can\n"
                 "// reach a storage key (pluma: no URL is built from it, every DC is the Pluma server).\n")

    # No HTTP transport: the Pluma gateway takes MTProto over WebSocket only.
    # The build flags switch tweb's HTTP transport off (never the first
    # choice, no fallback, no uploads over it), and its Telegram addresses go.
    tree.replace_body(dc, "export class DcConfigurator {\n", "  public chosenServers: Servers",
                      "  // pluma: no HTTP transport (transportHTTP), so no addresses for it.\n\n",
                      must_contain=("sslSubdomains", "private dcOptions", "149.154.175.50"))
    tree.replace_block(dc, "  private transportHTTP = (", "\n  };\n",
                       "  // pluma: the Pluma gateway takes MTProto over WebSocket only, and the\n"
                       "  // build switches tweb's HTTP transport off: there is no HTTP endpoint.\n"
                       "  private transportHTTP = (dcId: DcId, connectionType: ConnectionType, premium?: boolean): HTTP => {\n"
                       "    return undefined;\n"
                       "  };\n",
                       must_contain=("this.sslSubdomains", "this.dcOptions", ".web.telegram.org/", "new HTTP("))
    # The two reads of the flags that ci/check_bundle.py looks for in the code:
    # what the flags compile out. Another form here makes that check blind.
    tree.expect("src/config/modes.ts", "  const httpOnly = Modes.http = isFlagOn('http');\n")
    tree.expect("src/config/modes.ts", " && !isFlagOn('noMultipleTransports'),\n")
    if (tree.root / ".env.production.local").exists():
        raise PatchError(".env.production.local: upstream ships one now; review what it sets")
    tree.write(".env.production.local",
               "# pluma: MTProto over WebSocket only; the Pluma gateway has no HTTP\n"
               "# transport (ci/patch.py). Vite reads this file after .env.\n"
               + "".join(f"{k}={v}\n" for k, v in TRANSPORT_FLAGS.items()))

    # The server key replaces Telegram's production and test keys: the test
    # mode (?test=1) talks to the same server.
    rsa = "src/lib/mtproto/rsaKeysManager.ts"
    tree.replace_body(rsa, "export class RSAKeysManager {\n", "  private publicKeysParsed: {",
                      f"  // pluma: the key of the Pluma server (fingerprint {c.fingerprint:#018x})\n"
                      "  // replaces Telegram's production and test keys.\n"
                      "  private publisKeysHex: RSAPublicKeyHex[] = [{\n"
                      f"    modulus: '{c.modulus}',\n"
                      f"    exponent: '{c.exponent}'\n"
                      "  }];\n\n",
                      must_contain=("e8bb3305c0b52c6cf2afdf7637313489", "private testPublicKeysHex", "private publisKeysHex"))
    tree.replace(rsa,
                 "  constructor() {\n"
                 "    if(Modes.test) {\n"
                 "      this.publisKeysHex = this.testPublicKeysHex;\n"
                 "    }\n"
                 "  }\n\n", "")
    tree.replace(rsa, "import Modes from '@config/modes';\n", "")

    # Application identity, and none of the behaviour of Telegram's own
    # deployment (web.telegram.org: its credentials, the switch to Web A).
    app = "src/config/app.ts"
    tree.replace(app, "export const MAIN_DOMAINS = ['web.telegram.org', 'webk.telegram.org'];\n",
                 "// pluma: never Telegram's own deployment.\n"
                 "export const MAIN_DOMAINS: string[] = [];\n")
    tree.replace(app, "  id: +import.meta.env.VITE_API_ID,\n",
                 "  // pluma: the api_id and api_hash of the Pluma web app.\n"
                 f"  id: {c.api_id},\n")
    tree.replace(app, "  hash: import.meta.env.VITE_API_HASH,\n", f"  hash: '{c.api_hash}',\n")
    tree.replace(app, "  pushServerKey: import.meta.env.VITE_PUSH_SERVER_KEY,\n",
                 "  // pluma: no web push until the server sends it with a key of its own.\n"
                 "  pushServerKey: '',\n")
    tree.expect(app, "  baseDcId: BASE_DC_ID as TrueDcId,\n")
    tree.replace(BASE_DC, "export const BASE_DC_ID = 2;\n",
                 "// pluma: the Pluma server is datacenter 1.\n"
                 "export const BASE_DC_ID = 1;\n")
    tree.sub(app, r"if\(App\.isMainDomain\) \{ // use Webogram credentials then\n(?:  App\.\w+ = '?[\w-]+'?;\n){3}\}\n\n", "")

    # Sign-in warms up connections to datacenters 2-5 for Telegram; the
    # Pluma server is the only one.
    tree.replace("src/pages/cards/SignInCard.tsx", "      const dcs = new Set([1, 2, 3, 4, 5]);\n",
                 "      // pluma: the Pluma server is the only datacenter.\n"
                 "      const dcs = new Set<number>();\n")

    # No session sync with t.me and telegram.me (scripts the client loads
    # from Telegram's sites after sign-in).
    tree.replace_body("src/lib/telegramMeWebManager.ts", "  public setAuthorized(canRedirect: boolean) {\n", "\n  }\n}\n",
                      "    // pluma: no session sync with t.me and telegram.me, Telegram's sites.\n"
                      "    return;",
                      must_contain=("_websync_", "'//t.me/' + path", "loadScript(url)"))

    # Web push: no subscription without a key of the server (Telegram's web
    # push key is gone with the build variables and the main-domain block).
    tree.replace("src/lib/webPushApiManager.ts",
                 "  public subscribe = (): Promise<PushSubscriptionNotify | void> => {\n"
                 "    if(!this.isAvailable) {\n",
                 "  public subscribe = (): Promise<PushSubscriptionNotify | void> => {\n"
                 "    // pluma: no web push subscription without the server's key.\n"
                 "    if(!this.isAvailable || !App.pushServerKey) {\n")

    # The page title and the installed app are "Pluma". The page names no
    # canonical address: where the server serves it is not known here.
    tree.replace_body("vite.config.ts", "const handlebarsPlugin = handlebars({\n  context: {\n", "\n  }\n});\n",
                      f"    title: '{c.app_name}',\n"
                      f"    description: '{c.app_name}'",
                      must_contain=("title: 'Telegram Web'", "url: 'https://web.telegram.org/k/'",
                                    "origin: 'https://web.telegram.org/'"))
    for line in ('    <meta property="og:url" content="{{url}}">\n',
                 '    <meta property="twitter:url" content="{{url}}">\n',
                 '    <link rel="canonical" href="{{origin}}">\n'):
        tree.replace("index.html", line, "")
    for rel in ("public/site.webmanifest", "public/site_apple.webmanifest"):
        patch_manifest(tree, rel, c)

    # The banner of contacts' birthdays opens the chat, not a gift.
    birthday_banner(tree)
    birthday_row(tree)

    # Tags of Saved Messages for every user, not only with Premium.
    saved_tags(tree)

    # Premium stickers for every user.
    premium_stickers(tree)
    premium_for_everyone(tree)
    round_video_length(tree)
    business(tree)
    no_ai_editor(tree)
    service_account(tree)
    transcription(tree)
    e2e_group_calls(tree)
    call_colors(tree)

    # Large files from the server's HTTPS CDN.
    cdn_https(tree, c)

    # The path to the server: the one that carries best of the build's.
    paths(tree)

    # Telegram's site off the screens a user reaches.
    for rel, old, new in TELEGRAM_SITE_EDITS:
        tree.replace(rel, old, new)

    # Pluma's name, icons, link scheme and colours.
    rebrand(tree, c)

    # The screens of a code sent through Telegram; their strings name the
    # real Telegram, so they come after the rename.
    login_code_screens(tree)

    # pluma.chat links instead of t.me ones.
    link_host(tree)

    help_section(tree)

    # A release of the site reaches open tabs.
    update_prompts(tree, c)

    # What was left of Telegram's palette and English.
    palette(tree)
    premium_gradient(tree)
    strings(tree)

    # "@all" in groups.
    mention_all(tree)

    # The sources and the strings of the Music section.
    music(tree)
    music_schema(tree)
    music_section(tree)
    music_chats(tree)


def verify(tree, c):
    """Checks the result independently of how the edits were made."""
    sources = {rel: tree.read(rel) for rel in tree.sources()}
    for rel in ("index.html", "vite.config.ts", "public/site.webmanifest", "public/site_apple.webmanifest"):
        sources[rel] = tree.read(rel)
    for rel, text in sources.items():
        traces = telegram_traces(text)
        if traces:
            kind, what = traces[0]
            raise PatchError(f"{rel}: Telegram's {kind} {what!r} is still there")
        m = re.search(r"import\.meta\.env\.(VITE_API_ID|VITE_API_HASH|VITE_PUSH_SERVER_KEY)\b", text)
        if m:
            raise PatchError(f"{rel}: the client still takes {m.group(1)} from the build variables")

    dc = sources["src/lib/mtproto/dcConfigurator.ts"]
    verify_server_ws_url(dc, c)
    rsa = sources["src/lib/mtproto/rsaKeysManager.ts"]
    if rsa.count("modulus: '") != 1 or f"modulus: '{c.modulus}'" not in rsa:
        raise PatchError("rsaKeysManager.ts: the server key is not the only one")
    app = sources["src/config/app.ts"]
    for s in (f"  id: {c.api_id},\n", f"  hash: '{c.api_hash}',\n"):
        if s not in app:
            raise PatchError(f"app.ts: no {s.strip()!r}")
    if "export const BASE_DC_ID = 1;\n" not in sources[BASE_DC]:
        raise PatchError(f"{BASE_DC}: the base datacenter is not 1")
    if "{{url}}" in sources["index.html"] or "{{origin}}" in sources["index.html"]:
        raise PatchError("index.html: a canonical address is still there")
    for rel in ("public/site.webmanifest", "public/site_apple.webmanifest"):
        m = json.loads(sources[rel])
        if m["name"] != c.app_name or "t.me" in sources[rel]:
            raise PatchError(f"{rel}: not the app's manifest")
    env = load_env(tree.root / ".env.production.local")
    if env != TRANSPORT_FLAGS:
        raise PatchError(f".env.production.local: {env}, expected {TRANSPORT_FLAGS}")

    # The brand: Pluma's icons, no Telegram in the strings, plm:// links.
    for rel, _ in ICONS:
        if tree.sha256("public/" + rel) != hashlib.sha256((BRAND / "web" / rel).read_bytes()).hexdigest():
            raise PatchError(f"public/{rel}: not Pluma's (brand/web)")
    if (tree.root / "public" / SCREENSHOT[0]).exists():
        raise PatchError(f"public/{SCREENSHOT[0]}: Telegram's screenshot is still there")
    for p in sorted((tree.root / "public/changelogs").glob(f"*_{c.version}.md")):
        raise PatchError(f"public/changelogs/{p.name}: upstream's message about this version is still there")
    for rel, _, _ in STRINGS:
        for line in sources[rel].split("\n"):
            m = _STRING_ENTRY.match(line)
            if rel == LANG_SIGN and line in LOGIN_CODE_STRING_LINES:
                continue  # the real Telegram, where the login code went
            if m and _TELEGRAM_WORD.search(m.group(2)):
                raise PatchError(f"{rel}: {m.group(2)[:60]!r} still says Telegram")
    code = {rel: _COMMENT.sub("", text) for rel, text in sources.items()}
    for rel, link in TELEGRAM_APP_LINKS:
        if code[rel].count(link) != 1:
            raise PatchError(f"{rel}: {code[rel].count(link)} occurrences of the Telegram app's link {link}, expected 1")
        code[rel] = code[rel].replace(link, "")
    for rel, text in code.items():
        m = _TG_LINK.search(text)
        if m:
            raise PatchError(f"{rel}: a tg: link ({m.group()!r}); Pluma's links are plm://")
    if "'plm://login?token='" not in sources["src/pages/cards/SignQRCard.tsx"]:
        raise PatchError("SignQRCard.tsx: the QR code does not sign in with plm://login")
    if '<g id="logo"' not in sources["index.html"]:
        raise PatchError("index.html: not Pluma's logo on the sign-in page")
    # People's identity colours: none of Telegram's that Pluma replaced is
    # left anywhere, as a CSS colour or a number.
    for identity, table in IDENTITY_COLORS.items():
        kept = {new.lower() for _, _, new in table}
        for _, old, _ in table:
            if old is None or old.lower() in kept:
                continue
            token = re.compile(rf"(?<![0-9A-Fa-f]){old[1:]}(?![0-9A-Fa-f])", re.IGNORECASE)
            for rel, text in sources.items():
                if token.search(text):
                    raise PatchError(f"{rel}: Telegram's {identity} identity colour {old} is still there")

    # The birthday banner: nothing of the gift flow or the Premium gate left.
    for s in ("premium_purchase_blocked", "showSendGift", "popups/sendGift", "appGiftsManager",
              "Suggestion.BirthdayContacts.Subtitle", "Suggestion.BirthdayContacts.Dismissed"):
        if s in sources[BIRTHDAYS]:
            raise PatchError(f"{BIRTHDAYS}: {s!r} is still there; the birthday banner must open the chat")

    # Tags of Saved Messages: no gate of theirs asks Premium, and nothing but
    # the tag gates asks savedTagsAvailable, so no other Premium feature opens.
    if "export default function savedTagsAvailable() {\n  return true;\n}\n" not in sources.get(SAVED_TAGS, ""):
        raise PatchError(f"{SAVED_TAGS}: tags of Saved Messages are not open to every user")
    for rel, text in sources.items():
        if rel != SAVED_TAGS and rel not in SAVED_TAG_GATES and "savedTagsAvailable" in text:
            raise PatchError(f"{rel}: asks savedTagsAvailable, which only the tag gates may")
    for rel in SAVED_TAG_GATES:
        text = sources[rel]
        if "savedTagsAvailable()" not in text:
            raise PatchError(f"{rel}: no tag gate asks savedTagsAvailable")
        gates = re.findall(r"if\(([^\n]*)\) \{\n\s*hotReloadGuard\.showPremiumPopup\(\{feature: 'saved_tags'\}\);", text)
        if text.count("feature: 'saved_tags'") != len(gates) + (rel == REACTIONS_MENU):
            raise PatchError(f"{rel}: a way to the Premium popup of tags the patch does not know")
        for condition in gates:
            if "savedTagsAvailable()" not in condition or re.search(r"premium", condition, re.IGNORECASE):
                raise PatchError(f"{rel}: the tag gate if({condition}) still asks Premium")
    if re.search(r"(?i)premium[^\n]*'Reactions\.Tag\.Description'", sources[REACTIONS_MENU]):
        raise PatchError(f"{REACTIONS_MENU}: the hint of tags still asks Premium")
    if "isPremium" in sources[TOPBAR_SEARCH] or "usePremium" in sources[TOPBAR_SEARCH]:
        raise PatchError(f"{TOPBAR_SEARCH}: the tags of the search still ask Premium")

    verify_premium_stickers(tree, sources)
    verify_premium_for_everyone(tree)
    verify_round_video_length(tree)
    verify_business(sources)
    verify_no_ai_editor(sources)
    verify_service_account(sources)
    verify_transcription(sources)
    verify_e2e_group_calls(sources)
    verify_call_colors(sources)
    verify_cdn_https(tree, c, sources)
    verify_paths(sources)

    # Links: pluma.chat is a link host of the app, its exact host only, and
    # no Telegram link host is left but the ones LINK_KEEP knows.
    match = sources[LINK_HOST_MATCH]
    if (f"export const PLUMA_LINK_HOST = '{LINK_HOST}';\n" not in match
            or "  if(matchUrlHost(url, [PLUMA_LINK_HOST])?.subdomain === '') {\n" not in match):
        raise PatchError(f"{LINK_HOST_MATCH}: {LINK_HOST} is not a link host of the app")
    if match.count(LINK_SITE_PATHS_TS) != 1 or match.count(LINK_SITE_CHECK) != 1:
        raise PatchError(f"{LINK_HOST_MATCH}: the pages of the site {LINK_HOST} would open as usernames")
    if re.search(r"const TELEGRAM_LINK_HOSTS = [^\n]*pluma", match):
        raise PatchError(f"{LINK_HOST_MATCH}: {LINK_HOST} must not take subdomains as usernames")
    for rel, text in sources.items():
        found = len(_TELEGRAM_LINK_HOST.findall(_COMMENT.sub("", text)))
        if found != LINK_KEEP.get(rel, 0):
            raise PatchError(f"{rel}: {found} Telegram link hosts (t.me), expected {LINK_KEEP.get(rel, 0)}; "
                             f"a link the client makes is {LINK_HOST}")
    if "exportedInvite.link.indexOf(" in sources[PROFILE]:
        raise PatchError(f"{PROFILE}: the invite link row cuts the link at t.me/")
    for rel, text in sources.items():
        if rel.startswith("src/"):
            found = len(_TELEGRAM_SITE.findall(_COMMENT.sub("", text)))
            if found != SITE_KEEP.get(rel, 0):
                raise PatchError(f"{rel}: {found} telegram.org hosts, expected {SITE_KEEP.get(rel, 0)}; "
                                 "does it lead the user to Telegram's services?")

    verify_verified_badge(sources)
    verify_help_section(sources)
    verify_login_code_screens(sources)
    verify_update_prompts(tree, c, sources)
    verify_palette(sources)
    verify_premium_gradient(tree, sources)
    verify_strings(sources)
    verify_mention_all(sources)
    verify_music(tree, sources)
    verify_music_schema(sources)
    verify_music_section(tree, sources)
    verify_music_chats(tree)



# --- Premium for everyone -----------------------------------------------------
# Task 071 (ADR 0041): every user has Premium and every boost-gated feature is
# open, so the server sends the Premium flag for everybody. Only what the flag
# would make wrong is edited: the star by every name, the purchase rows that
# show for anyone with Premium, and what the server does not serve.
PREMIUM_FOR_EVERYONE_EDITS = (
    ("src/components/generateTitleIcons.ts",
     "    } else if((peer as User.user).pFlags.premium && !isPremiumFeaturesHidden) {\n",
     "    } else if(false) { // pluma: no star: everybody has Premium\n"),
    ("src/components/sidebarLeft/index.ts",
     "      if(isPremium) sidebarHeader.append(statusBtnIcon);\n      else statusBtnIcon.remove();\n",
     "      // pluma: the server does not serve account.updateEmojiStatus.\n      statusBtnIcon.remove();\n"),
    # The other way to an emoji status: the menu of a custom emoji.
    ("src/helpers/dom/createStickersContextMenu.ts",
     "    verify: () => !!(rootScope.premium && doc)\n",
     "    verify: () => false // pluma: the server does not serve account.updateEmojiStatus\n"),
    # The remaining ways to an emoji status: a mini app, which asks the user
    # and then calls the method, and a link, whose fallback is the Premium promo.
    ("src/components/webApp.tsx",
     "    if(!doc) {\n"
     "      telegramWebView.dispatchWebViewEvent('emoji_status_failed', {error: 'SUGGESTED_EMOJI_INVALID'});\n",
     "    if(true) { // pluma: the server does not serve account.updateEmojiStatus\n"
     "      telegramWebView.dispatchWebViewEvent('emoji_status_failed', {error: 'SERVER_ERROR'});\n"),
    ("src/components/webApp.tsx",
     "    if(peer.pFlags.bot_can_manage_emoji_status) {\n"
     "      telegramWebView.dispatchWebViewEvent('emoji_status_access_requested', {status: 'allowed'});\n",
     "    if(true) { // pluma: the server does not serve bots.toggleUserEmojiStatusPermission\n"
     "      telegramWebView.dispatchWebViewEvent('emoji_status_access_requested', {status: 'cancelled'});\n"),
    ("src/lib/internalLinkProcessor.ts",
     "    // no button means no premium \u2014 the same promo the control itself\n"
     "    // shows when it is used without it (tdesktop: ShowPremiumPreviewBox).\n"
     "    // Nothing to reach, so nothing is closed to reach it.\n"
     "    if(!statusBtn) {\n"
     "      return showPremiumPopup({feature: 'emoji_status'});\n",
     "    // pluma: no button: the server does not serve account.updateEmojiStatus.\n"
     "    if(!statusBtn) {\n"
     "      return;\n"),
    # Gifts are sold for Stars, which do not exist here. tweb ignores the
    # stargifts_blocked of the app config, so its entries stay without an edit.
    ("src/components/chat/topbar.ts",
     "      verify: async() => (\n"
     "        this.chat.isChannel || (this.chat.peerId.isUser() && !this.chat.isBot && "
     "(await this.managers.appUsersManager.isRegularUser(this.peerId)))\n"
     "      ) && !(this.chat.type === ChatType.Logs)\n",
     "      verify: async() => false // pluma: no gifts (ADR 0041)\n"),
    ("src/components/peerProfile.tsx",
     "    verify: async() => isUser ?\n"
     "      await rootScope.managers.appUsersManager.isRegularUser(peerId.toUserId()) :\n"
     "      isBroadcast() && !context.isTopic\n",
     "    verify: async() => false // pluma: no gifts (ADR 0041)\n"),
    # The panel of collectibles in the QR code screen, whose "Browse Gifts" opens the store.
    ("src/components/popups/myQrCode.tsx",
     "    {id: 'emoji', icon: 'smile', iconClass: styles.iconEmoji, title: 'Emoji'},\n"
     "    {id: 'gifts', icon: 'gift', iconClass: styles.iconGifts, title: 'StarGiftTitle'}\n",
     "    {id: 'emoji', icon: 'smile', iconClass: styles.iconEmoji, title: 'Emoji'} // pluma: no gifts panel (ADR 0041)\n"),
    # The side button of the plate of a channel the user cannot post in, and
    # the links to the store.
    ("src/components/chat/input.ts",
     "        const hasGift = good && isBroadcast;\n",
     "        const hasGift = false; // pluma: no gifts (ADR 0041)\n"),
    ("src/lib/internalLinkProcessor.ts",
     "          case 'send-gift':\n"
     "            return showSendGiftPicker();\n"
     "          case 'send-gift/self':\n"
     "            return showSendGiftPopup({peerId: rootScope.myId});\n",
     "          // pluma: no gifts (ADR 0041)\n"
     "          case 'send-gift':\n"
     "          case 'send-gift/self':\n"
     "            return;\n"),
    # Boosts do not exist here: nothing waits for a level of a channel, no
    # screen, prompt or link offers one.
    ("src/components/chat/topbar.ts",
     "      text: 'BoostChannel',\n      onClick: onBoostClick,\n      verify: async() => this.chat.isBroadcast\n",
     "      text: 'BoostChannel',\n      onClick: onBoostClick,\n      verify: async() => false // pluma: boosts do not exist here (ADR 0041)\n"),
    ("src/components/chat/topbar.ts",
     "      text: 'BoostGroup',\n      onClick: onBoostClick,\n      verify: async() => this.chat.isMegagroup\n",
     "      text: 'BoostGroup',\n      onClick: onBoostClick,\n      verify: async() => false // pluma: boosts do not exist here (ADR 0041)\n"),
    ("src/lib/internalLinkProcessor.ts",
     "    showBoostPopup(peerId);\n  };\n\n  public processPremiumFeaturesLink",
     "    // pluma: a boost link opens the channel.\n    appImManager.setInnerPeer({peerId});\n  };\n\n  public processPremiumFeaturesLink"),
    ("src/components/sidebarRight/tabs/groupPermissions/groupPermissions.tsx",
     "        show: () => !!solidState.store.slowModeSeconds\n",
     "        show: () => false // pluma: boosts do not exist here (ADR 0041)\n"),
)


# --- help ------------------------------------------------------------------
#
# The section that ends Settings: the FAQ on telegram.org and the volunteers'
# support of Telegram (help.getSupport), as the other Pluma clients have none.

SETTINGS = "src/components/sidebarLeft/tabs/settings.tsx"
SETTINGS_SEARCH = "src/lib/settingsSearch/generated.ts"
SETTINGS_SEARCH_OPENERS = "src/lib/settingsSearch/openers.ts"
SETTINGS_SEARCH_REGISTRY = "src/lib/settingsSearch/registry.ts"
# The rows Settings hides while Premium cannot be bought (premium_purchase_blocked,
# settings.tsx); its search has no such condition and would still list them. The
# index is generated from the tabs when a build starts (settings-search-plugin),
# so the rows are dropped where the index is read, as upstream drops the wallet's.
SETTINGS_SEARCH_SALE_ROWS = ("Premium.Boarding.Title", "MenuTelegramStars",
                             "MenuTelegramStarsTon", "Chat.Menu.SendGift")


def help_section(tree):
    tree.replace(SETTINGS, "import askQuestion, {openTelegramFaq} from '@components/askQuestion';\n", "")
    tree.replace_block(SETTINGS, "      {/* help, the way tdesktop ends its main settings */}\n", "      </Section>\n",
                       "      {/* pluma: no help section: the FAQ and the volunteers' support are Telegram's. */}\n",
                       must_contain=("openTelegramFaq", "askQuestion(", "'AskAQuestion'"))
    for key in ("AskAQuestion", "TelegramFaq"):
        tree.replace(SETTINGS_SEARCH,
                     f"    {{id: 'AppSettingsTab:{key}', sectionId: 'AppSettingsTab', kind: 'row', titleLangKey: '{key}'}},\n",
                     "")
    sale_rows = ",\n".join(f"  'AppSettingsTab:{key}'" for key in SETTINGS_SEARCH_SALE_ROWS) + "\n"
    wallet_entries = "export const WALLET_ENTRIES = new Set([\n  'AppSettingsTab:WalletAttachMoney'\n]);\n"
    tree.replace(SETTINGS_SEARCH_OPENERS, wallet_entries,
                 wallet_entries + "\n"
                 "// pluma: rows Settings hides while Premium cannot be bought; the index lists them.\n"
                 f"export const SALE_ENTRIES = new Set([\n{sale_rows}]);\n")
    tree.replace(SETTINGS_SEARCH_REGISTRY, "NON_NAVIGABLE_SECTIONS, WALLET_ENTRIES} from './openers';",
                 "NON_NAVIGABLE_SECTIONS, SALE_ENTRIES, WALLET_ENTRIES} from './openers';")
    tree.replace(SETTINGS_SEARCH_REGISTRY, "    (isWalletReleased() || !WALLET_ENTRIES.has(entry.id)));\n",
                 "    (isWalletReleased() || !WALLET_ENTRIES.has(entry.id)) &&\n"
                 "    !SALE_ENTRIES.has(entry.id)); // pluma\n")


def verify_help_section(sources):
    for rel in (SETTINGS, SETTINGS_SEARCH):
        for s in ("openTelegramFaq", "askQuestion(", "AskAQuestion", "TelegramFaq"):
            if s in sources[rel]:
                raise PatchError(f"{rel}: {s!r} is still there; Settings has no help section")
    for key in SETTINGS_SEARCH_SALE_ROWS:
        if f"  'AppSettingsTab:{key}'" not in sources[SETTINGS_SEARCH_OPENERS]:
            raise PatchError(f"{SETTINGS_SEARCH_OPENERS}: the search still lists {key!r}, which Settings hides")
    if "!SALE_ENTRIES.has(entry.id)" not in sources[SETTINGS_SEARCH_REGISTRY]:
        raise PatchError(f"{SETTINGS_SEARCH_REGISTRY}: the search does not drop the rows of the sale")


# --- round videos: no limit of a minute, the living contour --------------------
# Owner, 2026-12-26 (task 169): a round video is not cut at 60 seconds. It is
# recorded up to 100 minutes, as a voice message of Telegram Desktop
# (history_view_voice_record_bar.cpp, kAudioVoiceMaxLength).
# Owner, 2026-12-27 (task 170): the ring that counted the minute is a living
# contour: two soft waves around the circle grow with the voice, a thin ring
# stays; on a pause the waves lie down. One formula in the five clients, in
# units of 1/166 of the circle's radius. The ring of progress is left for
# playing the recording back.
CHAT_RECORDING = "src/components/chat/recording/chatRecording.ts"
RECORDING_PANEL = "src/components/chat/recording/videoRecordingPanel.tsx"
RECORDING_STYLE = "src/scss/partials/_videoRecordingPanel.scss"
RECORDING_CONTOUR = "src/components/chat/recording/recordingContour.ts"
RECORDING_CONTOUR_SOURCE = """// pluma: the living contour of a round video being recorded: two soft waves
// around the circle grow with the voice, a thin ring stays; on a pause the
// waves lie down. The formula is one in the five Pluma clients, in units of
// 1/166 of the circle's radius.

import themeController from '@helpers/themeController';

const POINTS = 120;
const COLORS = {
  day: {waves: 'rgb(91, 122, 94)', ring: 'rgb(111, 143, 114)'},
  night: {waves: 'rgb(157, 187, 159)', ring: 'rgb(178, 206, 180)'}
};
/** How much larger than the circle the canvas is, for the waves to fit. */
export const CONTOUR_SCALE = 1.2;

export default class RecordingContour {
  private context: CanvasRenderingContext2D;
  private target = 0;
  private level = 0;
  private live = 0;
  private time = 0;
  private last = 0;
  private recording = false;
  private frame: number;
  private colors = COLORS.day;

  constructor(private canvas: HTMLCanvasElement) {
    this.context = canvas.getContext('2d');
  }

  public setRecording(recording: boolean) {
    this.recording = recording;
    if(!recording) this.target = 0;
    this.colors = themeController.isNight() ? COLORS.night : COLORS.day;
    this.start();
  }

  /** @param peak the loudest sample of the last piece of sound, 0..1 */
  public setPeak(peak: number) {
    const decibels = 20 * Math.log10(Math.max(1e-5, peak));
    this.target = this.recording ? Math.max(0, Math.min(1, (decibels + 35) / 33)) : 0;
  }

  public reset() {
    if(this.frame) cancelAnimationFrame(this.frame);
    this.frame = undefined;
    this.recording = false;
    this.target = this.level = this.live = this.last = 0;
  }

  private start() {
    if(!this.frame) this.frame = requestAnimationFrame(this.draw);
  }

  private wave(radius: number, amplitude: number, phase: number, alpha: number) {
    const {context} = this;
    context.beginPath();
    for(let i = 0; i < POINTS; ++i) {
      const angle = i / POINTS * Math.PI * 2;
      const wave = Math.sin(angle * 3 + phase) +
        0.7 * Math.sin(angle * 5 - phase * 1.3) +
        0.5 * Math.sin(angle * 2 + phase * 0.7);
      const r = radius + amplitude * (1 + wave * 0.42);
      context.lineTo(Math.cos(angle) * r, Math.sin(angle) * r);
    }
    context.closePath();
    context.globalAlpha = alpha;
    context.fillStyle = this.colors.waves;
    context.fill();
  }

  private draw = (now: number) => {
    this.frame = undefined;
    const {canvas, context, target} = this;
    const dt = this.last ? Math.min(0.05, (now - this.last) / 1000) : 0;
    this.last = now;
    this.level += (target - this.level) * Math.min(1, dt * (target > this.level ? 14 : 5));
    this.live += ((this.recording ? 1 : 0) - this.live) * Math.min(1, dt * 6);
    this.time += dt * this.live;

    const size = Math.round(canvas.clientWidth * window.devicePixelRatio);
    if(canvas.width !== size) canvas.width = canvas.height = size;
    const radius = size / CONTOUR_SCALE / 2;
    const unit = radius / 166;
    const loud = Math.sqrt(this.level);
    context.setTransform(1, 0, 0, 1, 0, 0);
    context.clearRect(0, 0, size, size);
    context.translate(size / 2, size / 2);
    this.wave(radius + unit, (4.5 + 9 * loud) * this.live * unit, this.time * 1.1, 0.3);
    this.wave(radius + unit, (2.8 + 5.2 * loud) * this.live * unit, 2 - this.time * 1.5, 0.45);
    context.beginPath();
    context.arc(0, 0, radius + unit, 0, Math.PI * 2);
    context.globalAlpha = 0.45 + 0.55 * this.live;
    context.strokeStyle = this.colors.ring;
    context.lineWidth = 3 * unit;
    context.stroke();

    if(this.recording || this.live > 0.01) this.start();
    else this.last = 0;
  };
}
"""
ROUND_VIDEO_LENGTH_EDITS = (
    (CHAT_RECORDING,
     "// Max duration of a round video note. Matches the cap official clients enforce\n"
     "// (`60s`); the recorder stops automatically when the progress ring fills.\n"
     "const VIDEO_RECORD_MAX_MS = 60_000;\n",
     "// pluma: no limit of a minute, only the voice messages' of Desktop.\n"
     "const VIDEO_RECORD_MAX_MS = 6_000_000;\n"),
    (CHAT_RECORDING,
     "        if(this.recordingType === 'video') this.voiceRecordingPanel?.pushPeak(peak);\n",
     "        if(this.recordingType === 'video') {\n"
     "          this.voiceRecordingPanel?.pushPeak(peak);\n"
     "          this.videoRecordingPanel?.setPeak(peak); // pluma: the living contour\n"
     "        }\n"),
    (RECORDING_PANEL,
     "import ProgressRing from '@components/progressRing';\n",
     "import ProgressRing from '@components/progressRing';\n"
     "import RecordingContour, {CONTOUR_SCALE} from '@components/chat/recording/recordingContour';\n"),
    (RECORDING_PANEL,
     "  ref: (video: HTMLVideoElement) => void,\n",
     "  ref: (video: HTMLVideoElement) => void,\n"
     "  contourRef: (canvas: HTMLCanvasElement) => void, // pluma\n"),
    (RECORDING_PANEL,
     "      <div\n        class=\"video-recording-circle\"\n",
     "      <canvas\n"
     "        ref={props.contourRef}\n"
     "        class=\"video-recording-contour\"\n"
     "        style={{width: `calc(min(${STAGE_SIZE}px, 90vw, 70vh) * ${CONTOUR_SCALE})`}}\n"
     "      />\n"
     "      <div\n        class=\"video-recording-circle\"\n"),
    (RECORDING_PANEL,
     "    let previewVideo: HTMLVideoElement;\n",
     "    let previewVideo: HTMLVideoElement;\n    let contour: RecordingContour; // pluma\n"),
    (RECORDING_PANEL,
     "      ref: (video) => previewVideo = video,\n",
     "      ref: (video) => previewVideo = video,\n"
     "      contourRef: (canvas) => contour = new RecordingContour(canvas),\n"),
    (RECORDING_PANEL,
     "      setModeSignal(m);\n",
     "      setModeSignal(m);\n      contour.setRecording(m === 'recording');\n"),
    (RECORDING_PANEL,
     "      setModeSignal(undefined);\n",
     "      setModeSignal(undefined);\n      contour.setRecording(false);\n"),
    (RECORDING_PANEL,
     "      setProgress: (value: number) => setProgressSignal(value),\n",
     "      setProgress: (value: number) => setProgressSignal(value),\n"
     "      setPeak: (peak: number) => contour.setPeak(peak),\n"),
    (RECORDING_PANEL,
     "        releasePreview();\n        element.remove();\n",
     "        contour.reset();\n        releasePreview();\n        element.remove();\n"),
    (RECORDING_PANEL,
     "  setProgress(progress: number): void;\n",
     "  setProgress(progress: number): void;\n"
     "  /** the loudest sample of the last piece of sound, 0..1 (pluma) */\n"
     "  setPeak(peak: number): void;\n"),
    (RECORDING_STYLE,
     ".video-recording-circle {\n",
     "// pluma: the living contour, under the circle.\n"
     ".video-recording-contour {\n"
     "  position: absolute;\n"
     "  aspect-ratio: 1;\n"
     "  pointer-events: none;\n"
     "}\n\n"
     "// The ring of progress is for playing the recording back.\n"
     ".video-recording-stage:not(.video-recording-stage--playing) .video-recording-progress-ring {\n"
     "  display: none;\n"
     "}\n\n"
     ".video-recording-circle {\n"),
)


def round_video_length(tree):
    if (tree.root / RECORDING_CONTOUR).exists():
        raise PatchError(f"{RECORDING_CONTOUR}: upstream has one of its own")
    tree.write(RECORDING_CONTOUR, RECORDING_CONTOUR_SOURCE)
    for rel, old, new in ROUND_VIDEO_LENGTH_EDITS:
        tree.replace(rel, old, new)


def verify_round_video_length(tree):
    if tree.read(RECORDING_CONTOUR) != RECORDING_CONTOUR_SOURCE:
        raise PatchError(f"{RECORDING_CONTOUR}: not the living contour")
    for rel, old, new in ROUND_VIDEO_LENGTH_EDITS:
        text = tree.read(rel)
        if text.count(new) != 1 or old in text.replace(new, ""):
            raise PatchError(f"{rel}: a round video still ends at a minute, or has no contour")


def premium_for_everyone(tree):
    for rel, old, new in PREMIUM_FOR_EVERYONE_EDITS:
        tree.replace(rel, old, new)


def verify_premium_for_everyone(tree):
    for rel, old, new in PREMIUM_FOR_EVERYONE_EDITS:
        text = tree.read(rel)
        if text.count(new) != 1 or old in text.replace(new, ""):
            raise PatchError(f"{rel}: the edit of task 071 is not there")


# --- Telegram Business --------------------------------------------------------
# Task 105 (ADR 0067): the server serves Telegram Business to everybody with
# Premium (everybody, ADR 0041). Settings shows the Business row inside the
# block of the sale (<Show when={!premiumBlocked()}>), which Pluma never shows;
# the row moves to a section of its own before that block, and the settings
# search lists it again (it is not in SETTINGS_SEARCH_SALE_ROWS). With Premium
# the Business popup opens the editors (popups/premium.tsx). Its "Do not hide
# ads" switch (SponsoredToggle) is gone: Pluma has no ads and does not serve
# account.toggleSponsoredMessages.
PROMO_SLIDE = "src/components/premium/promoSlide.tsx"
BUSINESS_ROW = ("          <Row clickable={() => hotReloadGuard.showBusinessPopup()}>\n"
                "            <Row.Icon icon=\"business_filled\" />\n"
                "            <Row.Title>{i18n('TelegramBusiness')}</Row.Title>\n"
                "          </Row>\n")
BUSINESS_EDITS = (
    (SETTINGS,
     "      <Show when={!premiumBlocked()}>\n"
     "        <Section>\n"
     "          <Row clickable={() => hotReloadGuard.showPremiumPopup()}>\n"
     "            <Row.Icon icon=\"premium_badge\" />\n"
     "            <Row.Title>{i18n('Premium.Boarding.Title')}</Row.Title>\n"
     "          </Row>\n" + BUSINESS_ROW,
     "      {/* pluma: Business is served to everybody with Premium (ADR 0067); the rest is the sale. */}\n"
     "      <Section>\n"
     + "".join(line[2:] + "\n" for line in BUSINESS_ROW.splitlines()) +
     "      </Section>\n"
     "      <Show when={!premiumBlocked()}>\n"
     "        <Section>\n"
     "          <Row clickable={() => hotReloadGuard.showPremiumPopup()}>\n"
     "            <Row.Icon icon=\"premium_badge\" />\n"
     "            <Row.Title>{i18n('Premium.Boarding.Title')}</Row.Title>\n"
     "          </Row>\n"),
    (PROMO_SLIDE,
     "import SponsoredToggle from '@components/premium/sponsoredToggle';\n",
     ""),
    (PROMO_SLIDE,
     "        <Show when={props.data.type === 'business' && props.data.isPremiumActive}>\n"
     "          <SponsoredToggle managers={props.data.managers} />\n"
     "        </Show>\n",
     "        {/* pluma: no ads to hide (ADR 0067), no switch. */}\n"),
)


def business(tree):
    for rel, old, new in BUSINESS_EDITS:
        tree.replace(rel, old, new)


def verify_business(sources):
    for rel, old, new in BUSINESS_EDITS:
        if (new and sources[rel].count(new) != 1) or old in sources[rel]:
            raise PatchError(f"{rel}: the Business edit of task 105 is not there")
    # The row is outside the sale block, once, and its search entry is not dropped.
    settings = sources[SETTINGS]
    row = settings.find("hotReloadGuard.showBusinessPopup()")
    sale = settings.find("      <Show when={!premiumBlocked()}>\n")
    if settings.count("hotReloadGuard.showBusinessPopup()") != 1 or row < 0 or sale < 0 or row > sale:
        raise PatchError(f"{SETTINGS}: the Business row is not outside the sale; read it")
    if "'AppSettingsTab:TelegramBusiness'" in sources[SETTINGS_SEARCH_OPENERS]:
        raise PatchError(f"{SETTINGS_SEARCH_OPENERS}: the search drops the Business row")
    if "SponsoredToggle" in sources[PROMO_SLIDE]:
        raise PatchError(f"{PROMO_SLIDE}: the ads switch is still there")


# --- No AI message editor (task 079) ------------------------------------------
# The AI editor rewrites, proofreads, restyles and translates a typed message
# (aiEditorPopup, createWithAiPopup: messages.composeMessageWithAI,
# messages.composeRichMessageWithAI and the aicompose.* tones); Pluma runs no
# language model to answer them (the owner's decision, 2026-11-11). Its
# button exists only where a field is given the chat's AI editor context:
# the chat's message field (RichMessageInput, whose toolbar AI button clicks
# that button) and the caption of the media popup (InputFieldMessage). Neither
# is given it now, so no button is made; the AI button of the formatting
# tooltip, which clicks the same button, is hidden.
AI_CHAT_INPUT = "src/components/chat/input.ts"
AI_NEW_MEDIA = "src/components/popups/newMedia.tsx"
AI_MARKUP_TOOLTIP = "src/components/chat/markupTooltip.ts"
NO_AI_EDITOR_EDITS = (
    (AI_CHAT_INPUT,
     "      ai: this.getAiEditorContext(),\n",
     "      // pluma: no AI editor, Pluma runs no language model (task 079).\n"),
    (AI_NEW_MEDIA,
     "        sendOnShortcut: true,\n        ai: chat.input.getAiEditorContext()\n      });\n",
     "        sendOnShortcut: true\n        // pluma: no AI editor, Pluma runs no language model (task 079).\n      });\n"),
    (AI_MARKUP_TOOLTIP,
     "    const aiAvailable = this.input.classList.contains('input-message-input');\n",
     "    const aiAvailable = false; // pluma: no AI editor, Pluma runs no language model (task 079)\n"),
)
# The editor's context is made by createAiEditorContext() for
# getAiEditorContext() alone, which nothing calls now; its button is made
# only by useAiEditorButton, for the two fields that get no context. Upstream
# adding a caller of either stops the patch until it is read.
_AI_CONTEXT_CALL = re.compile(r"\.getAiEditorContext\(|\bcreateAiEditorContext\(")
_AI_BUTTON_USE = re.compile(r"\buseAiEditorButton\(|<AiEditorButton\b")
AI_CONTEXT_CALLS = {AI_CHAT_INPUT: 1, "src/components/chat/inputState/createAiEditorContext.ts": 1}
AI_BUTTON_USES = {"src/components/richMessageInput/ai.tsx": 1, "src/components/richMessageInput/index.tsx": 1,
                  "src/components/richMessageInput/aiButton.tsx": 1, "src/components/inputFieldMessage.tsx": 1}


def no_ai_editor(tree):
    for rel, old, new in NO_AI_EDITOR_EDITS:
        tree.replace(rel, old, new)


def verify_no_ai_editor(sources):
    for rel, old, new in NO_AI_EDITOR_EDITS:
        text = sources[rel]
        if text.count(new) != 1 or old in text.replace(new, ""):
            raise PatchError(f"{rel}: the AI editor is offered again")
    for rel, text in sources.items():
        code = _COMMENT.sub("", text)
        found = len(_AI_CONTEXT_CALL.findall(code))
        if found != AI_CONTEXT_CALLS.get(rel, 0):
            raise PatchError(f"{rel}: {found} uses of the AI editor's context, expected {AI_CONTEXT_CALLS.get(rel, 0)}; "
                             "another way into the AI editor")
        found = len(_AI_BUTTON_USE.findall(code))
        if found != AI_BUTTON_USES.get(rel, 0):
            raise PatchError(f"{rel}: {found} AI editor buttons, expected {AI_BUTTON_USES.get(rel, 0)}; "
                             "another way into the AI editor")


# --- the service account (task 080) --------------------------------------------
# Pluma's support account (user.support, sent with no online status) is no
# volunteer of Telegram's support: where a user's last seen goes it reads
# "service account" (the owner's decision, 2026-11-11). Every such line of the
# client comes from getUserStatusString, which gives a support account the
# string SupportStatus: the chat's top bar and the profile through
# appImManager.getUserStatus, and the lists of contacts, of members, of search
# and of the popups. The string keeps its key and gets a new text: lang.ts has
# the English one, and the server's language pack the same key in every other
# language (pkg/langpack/override.json of the server), so that a downloaded
# language does not bring Telegram's "support" back. The account of service
# notifications (777000) has a string of its own, Peer.ServiceNotifications.
USER_STATUS = "src/components/wrappers/getUserStatusString.ts"
SERVICE_ACCOUNT_STRING = ("src/lang.ts", "  'SupportStatus': 'support',\n", "  'SupportStatus': 'service account',\n")
# What the text relies on: the status of a support account is this string,
# here alone.
SERVICE_ACCOUNT_STATUS = "      if(user.pFlags.support) {\n        key = 'SupportStatus';\n        break;\n      }\n"
_SUPPORT_STATUS_USE = re.compile(r"""['"`]SupportStatus['"`]""")
SUPPORT_STATUS_USES = {"src/lang.ts": 1, USER_STATUS: 1}


def service_account(tree):
    tree.expect(USER_STATUS, SERVICE_ACCOUNT_STATUS)
    tree.replace(*SERVICE_ACCOUNT_STRING)


def verify_service_account(sources):
    rel, old, new = SERVICE_ACCOUNT_STRING
    if sources[rel].count(new) != 1 or old in sources[rel]:
        raise PatchError(f"{rel}: a support account is not a service account")
    if sources[USER_STATUS].count(SERVICE_ACCOUNT_STATUS) != 1:
        raise PatchError(f"{USER_STATUS}: the status of a support account is not the string SupportStatus")
    for rel, text in sources.items():
        found = len(_SUPPORT_STATUS_USE.findall(_COMMENT.sub("", text)))
        if found != SUPPORT_STATUS_USES.get(rel, 0):
            raise PatchError(f"{rel}: {found} uses of 'SupportStatus', expected {SUPPORT_STATUS_USES.get(rel, 0)}; "
                             "is it still the status of a support account, and of nothing else?")


# --- voice and round messages to text -------------------------------------------
# Every user has Premium (ADR 0041) and the server transcribes voice and round
# messages for everybody (messages.transcribeAudio), so the chat offers their
# button as upstream does: wrapDocument gives a voice row its button
# (canTranscribeVoice), and wrapRoundVideoBubble a round video its own.
# A view-once voice or round message is never transcribed (the owner's
# decision, 2026-11-12), and Web K offers it no button as it is: a media with
# ttl_seconds is one canSeeMessageMedia hides, so the chat draws the message as
# a service line (isDrawnAsService) and returns before it wraps the document or
# the round video. The check fails when upstream changes any of that.
TRANSCRIBE_VOICE = "              canTranscribeVoice: true,\n              translatableParams,\n"
TRANSCRIBE_ROUND = "    if(isRound) {\n      wrapRoundVideoBubble({\n"
CAN_SEE_MEDIA = "src/lib/appManagers/utils/messages/canSeeMessageMedia.ts"
VIEW_ONCE_HIDDEN = ("  if((media as MessageMedia.messageMediaPhoto).ttl_seconds) {\n"
                    "    // const {document} = (media as MessageMedia.messageMediaDocument);\n"
                    "    // if(!document || (document as Document.document).type !== 'voice') {\n"
                    "    //   return false;\n"
                    "    // }\n"
                    "    return false;\n"
                    "  }\n")
VIEW_ONCE_MEDIA = ("const isSelfDestructingMediaMessage = (message: Message.message) => "
                   "!!(message.media as MessageMedia.messageMediaPhoto)?.ttl_seconds;\n")
VIEW_ONCE_AS_SERVICE = ("  return isStoryMentionMessage(message) || "
                        "(isSelfDestructingMediaMessage(message) && !canSeeMessageMedia(message));\n")
# renderMessage: the branch of a service line sets returnService, and the
# chat returns with it before it wraps a voice row or a round video.
VIEW_ONCE_SERVICE_LINE = "    if(isDrawnAsService(message)) {\n"
VIEW_ONCE_SERVICE_SET = "      returnService = true;\n"
VIEW_ONCE_RETURN = "    if(returnService) {\n"
VIEW_ONCE_ORDER = (VIEW_ONCE_SERVICE_LINE, VIEW_ONCE_SERVICE_SET, VIEW_ONCE_RETURN)


def transcription(tree):
    for text in (TRANSCRIBE_VOICE, TRANSCRIBE_ROUND, VIEW_ONCE_MEDIA, VIEW_ONCE_AS_SERVICE, *VIEW_ONCE_ORDER):
        tree.expect(BUBBLES, text)
    tree.expect(CAN_SEE_MEDIA, VIEW_ONCE_HIDDEN)


def verify_transcription(sources):
    bubbles = sources[BUBBLES]
    for text in (TRANSCRIBE_VOICE, TRANSCRIBE_ROUND):
        if bubbles.count(text) != 1:
            raise PatchError(f"{BUBBLES}: a voice or round message has no button of its text")
    if sources[CAN_SEE_MEDIA].count(VIEW_ONCE_HIDDEN) != 1:
        raise PatchError(f"{CAN_SEE_MEDIA}: a view-once media is not hidden, so it may offer its transcription")
    if bubbles.count(VIEW_ONCE_MEDIA) != 1 or bubbles.count(VIEW_ONCE_AS_SERVICE) != 1:
        raise PatchError(f"{BUBBLES}: a view-once message is not drawn as a service line, "
                         "which offers no transcription")
    if any(bubbles.count(text) != 1 for text in VIEW_ONCE_ORDER):
        raise PatchError(f"{BUBBLES}: a service line is not returned with as it was, "
                         "so a view-once message may be wrapped as a voice or round one")
    order = [bubbles.find(text) for text in VIEW_ONCE_ORDER]
    if order != sorted(order) or order[-1] > min(bubbles.find(TRANSCRIBE_VOICE), bubbles.find(TRANSCRIBE_ROUND)):
        raise PatchError(f"{BUBBLES}: a service line is wrapped as a voice or round message, "
                         "so a view-once one would offer its transcription")


# --- end-to-end group calls (task 094) ---------------------------------------------
#
# ADR 0060 of the server (the owner's decisions of 2026-11-12): every group call is end-to-end, a chat's and a
# channel's video chat too, not only a conference; nobody joins one as a channel; there are no RTMP streams;
# a browser that cannot encrypt frames does not open a group call; the client reports the state of its
# encryption to the SFU.
#
# Web K has the whole end-to-end path of a conference (lib/calls/e2e, a port of tde2e): a key born in the
# encryption worker, the chain's last block, a block that adds us (phone.joinGroupCall with public_key and
# block), the chain's polling and pushes, the emoji, the only_left removal of members who left, and the frame
# transforms (RTCRtpScriptTransform). Which path a call takes was decided by how it was joined, not by the
# server: a chat's video chat went the legacy way (GroupCallsController.joinGroupCall ->
# joinGroupCallInternal, no key), a conference the end-to-end one (joinConference -> joinConferenceCommon ->
# GroupCallInstance.attachE2e). Now a chat's call goes the end-to-end way, by its inputGroupCall(id,
# access_hash) and with its chat, and keeps the interface of a chat's call: GroupCallInstance.isConference,
# which the interface and the simulcast asked, is split into isE2e (the crypto: transport recovery, the
# conference's blackhole probe, joining as someone else) and isConference (an end-to-end call without a chat:
# no admins, its own link, no speaker invites). The places that asked `instance.e2e` for the interface of a
# conference (invites, the link, the settings, removing a participant, the question on leaving it for another
# call) ask isConference; the emoji badge and the members with access keep asking `e2e`, so a chat's call shows
# them as a conference does.
#
# Joining as a channel is gone: a chain member is a user (a block adds a user_id), so the account is who
# joins. chooseGroupCallJoinAs asks nobody and the call's settings offer no "Display me as..."; the server
# answers phone.getGroupCallJoinAs with the user alone and refuses another join_as anyway.
#
# A browser without RTCRtpScriptTransform (environment/conferenceCallSupport.ts) cannot encrypt frames: the
# ways into a chat's call (AppImManager.joinGroupCall, joinCallFromLink) tell it so with the string a
# conference has for it (ConferenceCall.Unsupported) and join or start nothing. A transform that cannot be
# attached already ends the call (GroupCallInstance.failE2eTransform).
#
# RTMP streams: their parts come from the server unencrypted. IS_LIVE_STREAM_SUPPORTED, upstream's own switch
# for a browser that cannot play them, is off: no "Stream With..." in the chat's menu (topbar.ts), no live
# plate (topbarPlates.ts), no stream action in a profile (peerProfile.tsx), no RTMP player set up
# (appDialogsManager.ts). What could still lead to one, a link and the list of active calls, finds
# joinLiveStream refusing, and the player is opened by nothing. Web K has no live stories: stories.startLive
# and messageMediaVideoStream are in its schema only.
#
# Recording: the server does not serve phone.toggleGroupCallRecord (ADR 0060 §4). A chat's call in Web K has no
# recording entry; the RTMP player's menu had the only ones ("Start Recording", "Stop Recording"), and they go.
#
# The status report, PlumaE2EStatus v1 of ADR 0060 §5, the same for every Pluma client: every 5 s, by its own
# timer and the first 5 s after the join, the main connection sends it over its data channel while that is open,
# exactly these fields: colibriClass, v (1), seq (from 1 for each join), height and lastBlock (the hash prefix of
# the block at that height; tde2e's block hash is over the local form, which is how the server keeps a block),
# offset0 and offset1 (the cursors the sub-chains are polled from), error (the tde2e code of a sticky failure),
# sendEpochs, decryptEpochs, unknownEpochs, encrypted, encryptFailed and the senders (user, ok, unknownEpoch,
# tooOld, duplicate, failed, lastOkMs) by user. The frame counters and the two epoch lists are what happened
# since the last report: the worker, where the frames are, starts them again when a report takes them. The
# lists are bounded (15, 15, 8, 100 senders) and the JSON to 16 KiB, past which the senders decrypted longest
# ago go. No key, nonce, emoji or frame goes in.
#
# Self-healing, ADR 0060 §5: a joined call rejoins with a new key when (1) tde2e fails for good (upstream left the
# call, groupCallInstance.ts callFailed), (2) its sub-chain 0 stays behind the server's next_offset with no block
# applied for more than 12 s, (3) a request meets GROUPCALL_FORBIDDEN (upstream already rejoins), (4) for 15 s
# frames came from senders and none decrypted while its chain is current. Those rejoins wait 0, 2 and 5 s and up
# to 1 s more at random, and the fourth within 5 minutes leaves the call with PlumaCall.EncryptionFailed
# (GroupCallsController.recoverConference). The rejoins of a failed transport stay as upstream has them and count
# for nothing; so do the retries of a join that met CONF_WRITE_CHAIN_INVALID, which are part of that join.
#
# Those retries, ADR 0060 §5 (as of 2026-11-13): upstream reads the last block again and joins on it, 5 attempts
# at most (groupCallConnectionInstance.ts:385, 408), which drops members of a herd that joins again at once after
# a restart of the SFU, each a block on the same height and one a round through. A refusal counts toward 10 in a
# row only when the last block read after it is the one the refused block was built on; while the chain moves
# the join goes on, for 100 attempts at most.

GROUP_CALLS = "src/lib/calls/groupCallsController.ts"
GROUP_CALL = "src/lib/calls/groupCallInstance.ts"
GROUP_CALL_CONNECTION = "src/lib/calls/groupCallConnectionInstance.ts"
E2E_CALL = "src/lib/calls/e2e/call.ts"
E2E_BLOCKCHAIN = "src/lib/calls/e2e/blockchain.ts"
E2E_WORKER = "src/lib/calls/e2e/encrypt.worker.ts"
E2E_PROTOCOL = "src/lib/calls/e2e/encryptWorkerProtocol.ts"
E2E_HOST = "src/lib/calls/e2e/encryptWorkerHost.ts"
IM_MANAGER = "src/lib/appImManager.ts"
JOIN_AS = "src/components/groupCall/joinAs.ts"
CALL_SETTINGS = "src/components/call/settingsPopup.tsx"
GROUP_CALL_POPUP = "src/components/groupCall/index.tsx"
GROUP_CALL_PARTICIPANTS = "src/components/groupCall/participants.ts"
SHARE_INVITE = "src/components/call/shareInviteLink.ts"
LIVE_STREAM_SUPPORT = "src/environment/liveStreamSupport.ts"
CONFERENCE_SUPPORT = "src/environment/conferenceCallSupport.ts"
RTMP_VIEWER = "src/components/mediaViewer/rtmp.ts"

_ADR = "(ADR 0060 of the server)"

E2E_GROUP_CALL_EDITS = (
    # A chat's call takes the end-to-end path, by its id and access hash, with its chat and its speaker invite.
    (GROUP_CALLS,
     "import {\n  findGroupCallChainUpdate\n} from '@lib/calls/helpers/groupCallUpdates';\n",
     "import {\n  findGroupCallChainUpdate,\n  groupCallToInput\n} from '@lib/calls/helpers/groupCallUpdates';\n"),
    (GROUP_CALLS,
     "  account?: CallAccount;\n};\ntype ConferenceStartOptions = {\n",
     "  account?: CallAccount;\n"
     "  /** pluma: the speaker invite of a chat's call it is joined by (phone.joinGroupCall `invite_hash`). */\n"
     "  inviteHash?: string;\n"
     "};\ntype ConferenceStartOptions = {\n"),
    (GROUP_CALLS,
     "    const streamManager = await createMainStreamManager(muted, joinVideo);\n"
     "    return this.joinGroupCallInternal(chatId, groupCallId, streamManager, muted, joinVideo, account, joinAs, inviteHash)\n"
     "    .then(() => {\n"
     "      // have to refresh participants because of the new connection\n"
     "      const {currentGroupCall} = this;\n"
     "      if(!currentGroupCall) return;\n"
     "      // The transport join is already accepted. Initial roster hydration is\n"
     "      // best-effort and will be refreshed by later participant updates, but\n"
     "      // the worker-proxy rejection still needs an observer.\n"
     "      this.replayCachedParticipants(currentGroupCall, 'initial group call participant hydration failed');\n"
     "    });\n"
     "  }\n",
     f"    // pluma: every group call is end-to-end {_ADR}. A chat's video chat is joined the way a\n"
     "    // conference is: a key of its own, born in the encryption worker, a block that adds us to the call's\n"
     "    // chain (`public_key` and `block` of phone.joinGroupCall), every frame encrypted; it keeps the interface\n"
     "    // of a chat's call (GroupCallInstance.isConference). A chain member is a user, so the account joins:\n"
     "    // `joinAs` is the account (chooseGroupCallJoinAs) and is not sent.\n"
     "    const groupCall = await account.managers.appGroupCallsManager.getGroupCallFull(groupCallId);\n"
     "    if(groupCall?._ !== 'groupCall') {\n"
     "      throw new Error('The group call is over');\n"
     "    }\n"
     "\n"
     "    await this.joinConference({\n"
     "      input: groupCallToInput(groupCall),\n"
     "      selfUserId: BigInt(account.myId),\n"
     "      chatId,\n"
     "      muted,\n"
     "      joinVideo,\n"
     "      account,\n"
     "      inviteHash\n"
     "    });\n"
     "  }\n"),
    (GROUP_CALLS,
     "    return instance.isConference ?\n      this.recoverConference(instance, reason) :\n",
     f"    // pluma: an end-to-end call, a chat's too, is joined again with a new key {_ADR}\n"
     "    return instance.isE2e ?\n      this.recoverConference(instance, reason) :\n"),
    (GROUP_CALLS,
     "    if(instance.isConference) {\n      throw new Error('A conference is joined as the account only');\n    }\n",
     f"    // pluma: a chain member is a user: every group call is joined as the account {_ADR}\n"
     "    if(instance.isE2e) {\n      throw new Error('An end-to-end call is joined as the account only');\n    }\n"),
    (GROUP_CALLS,
     "    instance.inviteHash = inviteHash;\n"
     "    // * only a rejoin under way now that goes out with it does instead\n"
     "    const isRejoining = this.groupCallRejoins.has(instance);\n"
     "    await this.rejoinUnlessJoined(instance, (options) => isRejoining && options.inviteHash === inviteHash, 'invite-hash');\n",
     "    instance.inviteHash = inviteHash;\n"
     f"    // pluma: a chat's call is end-to-end {_ADR}: it is joined again the way a conference is\n"
     "    // rebuilt, with a new key, and the invite goes with that join (recoverConference).\n"
     "    await this.recoverConference(instance, 'invite-hash');\n"),
    (GROUP_CALLS,
     "    if(!call || !this.currentGroupCall.e2e) {\n",
     "    if(!call || !this.currentGroupCall.isConference) {\n"),
    (GROUP_CALLS,
     "        outboundMediaRecoveryUsed: opts.outboundMediaRecoveryUsed,\n        account: opts.account\n      });\n",
     "        outboundMediaRecoveryUsed: opts.outboundMediaRecoveryUsed,\n        account: opts.account,\n"
     "        inviteHash: opts.inviteHash\n      });\n"),
    (GROUP_CALLS,
     "    commitRebuiltBlock?: () => Promise<void>;\n    account: CallAccount;\n  }): Promise<GroupCallInstance> {\n",
     "    commitRebuiltBlock?: () => Promise<void>;\n    account: CallAccount;\n"
     "    // pluma: the speaker invite of a chat's call (phone.joinGroupCall `invite_hash`)\n"
     "    inviteHash?: string;\n  }): Promise<GroupCallInstance> {\n"),
    (GROUP_CALLS,
     "      instance = createdInstance;\n",
     "      instance = createdInstance;\n      createdInstance.inviteHash = opts.inviteHash;\n"),
    (GROUP_CALLS,
     "          isMuted: opts.muted ?? true,\n          joinVideo: opts.joinVideo,\n          rejoin: false,\n",
     "          isMuted: opts.muted ?? true,\n          joinVideo: opts.joinVideo,\n          rejoin: false,\n"
     "          inviteHash: opts.inviteHash,\n"),
    (GROUP_CALLS,
     "        if(this.currentGroupCall === instance && state === GROUP_CALL_STATE.CLOSED) {\n"
     "          this.setCurrentGroupCall(null);\n"
     "          this.stopConnectingSound();\n"
     "          if(joinedSuccessfully && !this.recoveringConferences.has(instance)) {\n",
     "        if(this.currentGroupCall === instance && state === GROUP_CALL_STATE.CLOSED) {\n"
     "          this.setCurrentGroupCall(null);\n"
     "          this.stopConnectingSound();\n"
     "          // pluma: a chat's call, as its legacy join did: the chat's call buttons see it gone\n"
     "          if(instance.chatId) rootScope.dispatchEvent('chat_update', instance.chatId);\n"
     "          if(joinedSuccessfully && !this.recoveringConferences.has(instance)) {\n"),
    (GROUP_CALLS,
     "    const isConference = instance.isConference;\n    let stopped = false;\n",
     f"    // pluma: the transport of an end-to-end call, a chat's too {_ADR}\n"
     "    const isE2e = instance.isE2e;\n    let stopped = false;\n"),
    (GROUP_CALLS,
     "    if(IS_CHROMIUM && isConference) {\n",
     "    if(IS_CHROMIUM && isE2e) {\n"),
    (GROUP_CALLS,
     "          account: getCallAccountOf(instance)\n        });\n",
     "          account: getCallAccountOf(instance),\n          inviteHash: instance.inviteHash\n        });\n"),
    # The crypto and the interface asked one getter; now each asks its own.
    (GROUP_CALL,
     "  public get isConference(): boolean {\n    return !!this.e2e || this.selfUserId !== undefined;\n  }\n",
     f"  // pluma: end-to-end, the crypto of a conference: every group call, a chat's video chat too\n"
     f"  // {_ADR}. The transport, its recovery and joining as someone else ask this.\n"
     "  public get isE2e(): boolean {\n    return !!this.e2e || this.selfUserId !== undefined;\n  }\n"
     "\n"
     "  // pluma: a conference, the end-to-end call no chat stands behind (its creator runs it, it has its own\n"
     "  // link and no speaker invites): what the interface asks. A chat's video chat keeps a chat call's.\n"
     "  public get isConference(): boolean {\n"
     "    return this.isE2e && (!this.chatId || this.chatId === NULL_PEER_ID);\n"
     "  }\n"
     "\n"
     "  // pluma: the state of the call's encryption for the SFU (PlumaE2EStatus v1, ADR 0060 §5 of the server) once\n"
     "  // the chain is open: the worker's part, which it starts again once taken, and the cursors this instance\n"
     "  // polls the two sub-chains from.\n"
     "  public async takeE2eStatusReport(): Promise<E2eStatusReportFields | undefined> {\n"
     "    if(!this.e2e || !this.e2eActive || this.e2eActivating) return;\n"
     "    const report = await this.e2e.takeE2eReport();\n"
     "    return {...report, offset0: this.e2eChainOffsets[0], offset1: this.e2eChainOffsets[1]};\n"
     "  }\n"
     "\n"
     "  // pluma: rules 2 and 4 of the self-healing (ADR 0060 §5 of the server); rule 1 is the worker's callFailed,\n"
     "  // rule 3 GROUPCALL_FORBIDDEN (requestConferenceRecoveryForForbidden), and the controller bounds the rejoins\n"
     "  // they ask for. Rule 2: the server's sub-chain 0 is ahead of what this client applied and no block applies,\n"
     "  // for E2E_CHAIN_BEHIND_MS. Rule 4: for as long as the worker's E2E_DECRYPT_STALL_MS, frames came from\n"
     "  // senders and not one of them decrypted, while this client's chain is current: the fault is this client's.\n"
     "  // One sender that fails while others decrypt is that sender's, caught by its own rules.\n"
     "  private async checkE2eSelfHealing(): Promise<void> {\n"
     "    if(!this.e2e || !this.e2eActive || this.e2eActivating || this.conferenceRecoveryDispatched ||\n"
     "       this.checkingE2eSelfHealing) {\n"
     "      return;\n"
     "    }\n"
     "\n"
     "    const now = performance.now();\n"
     "    if(this.e2eServerChainOffset0 > this.e2eChainOffsets[0]) {\n"
     "      this.e2eChainBehindSince ??= now;\n"
     "      if(now - this.e2eChainBehindSince > E2E_CHAIN_BEHIND_MS) {\n"
     "        this.requestConferenceRecovery('chain-behind');\n"
     "      }\n"
     "      return;\n"
     "    }\n"
     "\n"
     "    this.e2eChainBehindSince = undefined;\n"
     "    this.checkingE2eSelfHealing = true;\n"
     "    try {\n"
     "      const stalled = await this.e2e.isDecryptStalled();\n"
     "      if(stalled && this.e2eActive && !this.conferenceRecoveryDispatched &&\n"
     "         this.e2eServerChainOffset0 <= this.e2eChainOffsets[0]) {\n"
     "        this.requestConferenceRecovery('decrypt-stalled');\n"
     "      }\n"
     "    } catch(err) {\n"
     "      this.log.warn('e2e self-healing check failed', err);\n"
     "    } finally {\n"
     "      this.checkingE2eSelfHealing = false;\n"
     "    }\n"
     "  }\n"),
    (GROUP_CALL,
     "import type {CallStatusSnapshot} from '@lib/calls/e2e/encryptWorkerProtocol';\n",
     "import type {CallStatusSnapshot, E2eStatusReportFields} from '@lib/calls/e2e/encryptWorkerProtocol';\n"),
    # Self-healing: a failure of the encryption rejoins instead of leaving, and the instance watches its chain and
    # its decryption.
    (GROUP_CALL,
     "const E2E_CHAIN_POLL_INTERVAL_MS = 1500;\n",
     "const E2E_CHAIN_POLL_INTERVAL_MS = 1500;\n"
     "// pluma: the self-healing of an end-to-end call (ADR 0060 §5 of the server): how often rules 2 and 4 are\n"
     "// checked, and how long this client's sub-chain 0 may stay behind the server's while no block applies (the\n"
     "// 10 s an old epoch stays usable, tde2e FORGET_EPOCH_DELAY of Call.h, and a margin)\n"
     "const E2E_SELF_HEALING_CHECK_MS = 1000;\n"
     "const E2E_CHAIN_BEHIND_MS = 12000;\n"),
    (GROUP_CALL,
     "  private e2eChainOffsets: {0: number; 1: number} = {0: 0, 1: 0};\n",
     "  private e2eChainOffsets: {0: number; 1: number} = {0: 0, 1: 0};\n"
     "  // pluma: the farthest next_offset of sub-chain 0 the server announced, since when this client has been behind\n"
     "  // it with no block applied, and the timer of rules 2 and 4 of the self-healing (checkE2eSelfHealing)\n"
     "  private e2eServerChainOffset0 = 0;\n"
     "  private e2eChainBehindSince: number | undefined;\n"
     "  private e2eSelfHealingInterval: ReturnType<typeof setInterval> | undefined;\n"
     "  private checkingE2eSelfHealing = false;\n"),
    (GROUP_CALL,
     "    if(!this.isValidE2eChainBatch(subChainId, blocks, nextOffset, requestedOffset)) {\n"
     "      return Promise.resolve(false);\n"
     "    }\n"
     "\n"
     "    const firstOffset = nextOffset - blocks.length;\n"
     "    if(subChainId === 1 && requestedOffset === 0 && this.e2eChainOffsets[1] === 0 && firstOffset > 0) {\n",
     "    if(!this.isValidE2eChainBatch(subChainId, blocks, nextOffset, requestedOffset)) {\n"
     "      return Promise.resolve(false);\n"
     "    }\n"
     "\n"
     "    // pluma: how far the server's sub-chain 0 goes, for rule 2 of the self-healing (checkE2eSelfHealing)\n"
     "    if(subChainId === 0 && nextOffset > this.e2eServerChainOffset0) {\n"
     "      this.e2eServerChainOffset0 = nextOffset;\n"
     "    }\n"
     "\n"
     "    const firstOffset = nextOffset - blocks.length;\n"
     "    if(subChainId === 1 && requestedOffset === 0 && this.e2eChainOffsets[1] === 0 && firstOffset > 0) {\n"),
    (GROUP_CALL,
     "      pending.delete(offset);\n      this.e2eChainOffsets[subChainId] = offset + 1;\n    }\n  }\n",
     "      pending.delete(offset);\n      this.e2eChainOffsets[subChainId] = offset + 1;\n"
     "      // pluma: a block applied, so this client is not stuck behind the server (rule 2 of the self-healing)\n"
     "      if(subChainId === 0) this.e2eChainBehindSince = undefined;\n"
     "    }\n  }\n"),
    (GROUP_CALL,
     "    // Watchdog: detect + self-heal a silent poller stall (see field comment).\n"
     "    if(!this.e2eWatchdogInterval) {\n"
     "      this.e2eWatchdogInterval = setInterval(() => {\n"
     "        this.e2eWatchdogTick();\n"
     "      }, E2E_WATCHDOG_INTERVAL_MS);\n"
     "    }\n"
     "  }\n",
     "    // Watchdog: detect + self-heal a silent poller stall (see field comment).\n"
     "    if(!this.e2eWatchdogInterval) {\n"
     "      this.e2eWatchdogInterval = setInterval(() => {\n"
     "        this.e2eWatchdogTick();\n"
     "      }, E2E_WATCHDOG_INTERVAL_MS);\n"
     "    }\n"
     "\n"
     f"    // pluma: rules 2 and 4 of the self-healing {_ADR}\n"
     "    if(!this.e2eSelfHealingInterval) {\n"
     "      this.e2eChainBehindSince = undefined;\n"
     "      this.e2eSelfHealingInterval = setInterval(() => {\n"
     "        void this.checkE2eSelfHealing();\n"
     "      }, E2E_SELF_HEALING_CHECK_MS);\n"
     "    }\n"
     "  }\n"),
    (GROUP_CALL,
     "    if(this.e2eWatchdogInterval) {\n"
     "      clearInterval(this.e2eWatchdogInterval);\n"
     "      this.e2eWatchdogInterval = undefined;\n"
     "    }\n"
     "  }\n",
     "    if(this.e2eWatchdogInterval) {\n"
     "      clearInterval(this.e2eWatchdogInterval);\n"
     "      this.e2eWatchdogInterval = undefined;\n"
     "    }\n"
     "    if(this.e2eSelfHealingInterval) {\n"
     "      clearInterval(this.e2eSelfHealingInterval);\n"
     "      this.e2eSelfHealingInterval = undefined;\n"
     "    }\n"
     "  }\n"),
    (GROUP_CALL,
     "      this.log.error('e2e: callFailed — leaving; reason:', message);\n"
     "      this.e2eFatalError ??= new Error(message);\n"
     "      // Leave, do NOT discard. `hangUp(true)` routes to phone.discardGroupCall,\n"
     "      // which ends the conference for EVERY participant — so one client failing\n"
     "      // to apply a block used to tear down everyone else's call. Our e2e state\n"
     "      // being unusable is a statement about this client only; the others may be\n"
     "      // perfectly healthy, and if they are not, they will each decide that for\n"
     "      // themselves.\n"
     "      // Before/during activation the join transaction owns rollback. Let\n"
     "      // activateE2e reject into it instead of racing it with a second leave.\n"
     "      if(this.e2eActive && !this.e2eActivating) this.hangUpAfterFatalFailure();\n"
     "    });\n",
     "      // pluma: any other sticky tde2e failure of a joined call is rule 1 of the self-healing (ADR 0060 §5 of\n"
     "      // the server): a full rejoin with a new key, as tdesktop answers every tde2e failure (\"TdE2E: Got\n"
     "      // failure, scheduling rejoin!\", calls_group_call.cpp:787-790), never discarding the call for everyone.\n"
     "      // The controller bounds the rejoins and leaves with a message past them.\n"
     "      if(this.e2eActive && !this.e2eActivating) {\n"
     "        this.log.warn('e2e: callFailed — requesting full rejoin', message);\n"
     "        this.requestConferenceRecovery('e2e-failure');\n"
     "        return;\n"
     "      }\n"
     "\n"
     "      // Before/during activation the join transaction owns rollback. Let\n"
     "      // activateE2e reject into it instead of racing it with a leave.\n"
     "      this.log.error('e2e: callFailed before activation; reason:', message);\n"
     "      this.e2eFatalError ??= new Error(message);\n"
     "    });\n"),
    # The controller bounds the rejoins the encryption asks for.
    (GROUP_CALLS,
     "const OUTBOUND_MEDIA_BLACKHOLE_REASON = 'outbound-media-blackhole';\n",
     "const OUTBOUND_MEDIA_BLACKHOLE_REASON = 'outbound-media-blackhole';\n"
     "// pluma: the rejoins of the self-healing of an end-to-end call (ADR 0060 §5 of the server): at most\n"
     "// E2E_REJOINS_LIMIT in a rolling E2E_REJOINS_PERIOD_MS, then the call is left with a message; before each, the\n"
     "// delay of its place in that window and a random part. Every rejoin changes the key for everyone, and\n"
     "// members rejoining at once collide in CONF_WRITE_CHAIN_INVALID. Only the encryption's reasons count: a\n"
     "// failed transport, an SSRC clash or a speaker link rejoin as they did, and the retries of a join that met\n"
     "// CONF_WRITE_CHAIN_INVALID are part of that join (GroupCallConnectionInstance).\n"
     "const E2E_REJOINS_LIMIT = 3;\n"
     "const E2E_REJOINS_PERIOD_MS = 5 * 60 * 1000;\n"
     "const E2E_REJOIN_DELAYS_MS = [0, 2000, 5000];\n"
     "const E2E_REJOIN_JITTER_MS = 1000;\n"
     "// What GroupCallInstance asks a rejoin for when its encryption fails: a sticky tde2e error (`e2e-failure`,\n"
     "// `membership-lost`), its chain behind the server's (`chain-behind`), GROUPCALL_FORBIDDEN on any of its\n"
     "// requests (`*-forbidden`), nothing decrypted from anybody (`decrypt-stalled`).\n"
     "const isE2eRejoinReason = (reason: string) => reason === 'e2e-failure' || reason === 'membership-lost' ||\n"
     "  reason === 'chain-behind' || reason === 'decrypt-stalled' || reason.endsWith('-forbidden');\n"),
    (GROUP_CALLS,
     "  private recoveringConferences = new WeakSet<GroupCallInstance>();\n",
     "  private recoveringConferences = new WeakSet<GroupCallInstance>();\n"
     "  // pluma: when the encryption of each call last asked a rejoin, within E2E_REJOINS_PERIOD_MS\n"
     "  private e2eRejoins = new Map<GroupCallId, number[]>();\n"),
    (GROUP_CALLS,
     "    this.log.warn('rejoining conference', {reason, id: instance.id});\n"
     "    const promise = (async() => {\n"
     "      try {\n"
     "        await instance.hangUp(false, false, true);\n",
     "    this.log.warn('rejoining conference', {reason, id: instance.id});\n"
     "    // pluma: a rejoin the encryption asks for waits its delay, and past the limit the call is left\n"
     "    const e2eRejoinDelay = isE2eRejoinReason(reason) ? this.takeE2eRejoinDelay(instance.id) : 0;\n"
     "    const promise = (async() => {\n"
     "      try {\n"
     "        if(e2eRejoinDelay === undefined) {\n"
     "          this.log.error('the encryption keeps failing — leaving the call', {reason, id: instance.id});\n"
     "          await instance.hangUp();\n"
     "          toastNew({langPackKey: 'PlumaCall.EncryptionFailed'});\n"
     "          return;\n"
     "        }\n"
     "        if(e2eRejoinDelay) {\n"
     "          await pause(e2eRejoinDelay);\n"
     "          this.assertConferenceTransition(generation);\n"
     "          if(this.currentGroupCall !== instance || instance.isClosing) return;\n"
     "        }\n"
     "        await instance.hangUp(false, false, true);\n"),
    (GROUP_CALLS,
     "  private assertConferenceTransition(generation?: number): void {\n",
     "  // pluma: the delay before the rejoin the encryption of call `id` asks for now, or undefined when it asked\n"
     "  // E2E_REJOINS_LIMIT times in the last E2E_REJOINS_PERIOD_MS already (ADR 0060 §5 of the server)\n"
     "  private takeE2eRejoinDelay(id: GroupCallId): number | undefined {\n"
     "    const now = performance.now();\n"
     "    const recent = (this.e2eRejoins.get(id) || []).filter((at) => now - at < E2E_REJOINS_PERIOD_MS);\n"
     "    if(recent.length >= E2E_REJOINS_LIMIT) {\n"
     "      this.e2eRejoins.delete(id);\n"
     "      return;\n"
     "    }\n"
     "\n"
     "    recent.push(now);\n"
     "    this.e2eRejoins.set(id, recent);\n"
     "    return E2E_REJOIN_DELAYS_MS[recent.length - 1] + Math.floor(Math.random() * E2E_REJOIN_JITTER_MS);\n"
     "  }\n"
     "\n"
     "  private assertConferenceTransition(generation?: number): void {\n"),
    ("src/lang.ts",
     "  'Error.AnError': 'An error occurred. Please try again later.',\n",
     "  'Error.AnError': 'An error occurred. Please try again later.',\n"
     "  'PlumaCall.EncryptionFailed': 'The encryption of this call keeps failing, so you left it. Join it again.',\n"),
    # The report goes over the main connection's data channel.
    (GROUP_CALL_CONNECTION,
     "const REMOTE_VIDEO_CONSTRAINTS_REFRESH_MS = 5000;\n",
     "const REMOTE_VIDEO_CONSTRAINTS_REFRESH_MS = 5000;\n"
     "// pluma: the status report of the call's encryption (PlumaE2EStatus v1, ADR 0060 §5 of the server): every 5 s\n"
     "// by its own timer, the first 5 s after the join, at most 16 KiB of JSON\n"
     "const E2E_STATUS_REPORT_INTERVAL_MS = 5000;\n"
     "const E2E_STATUS_REPORT_MAX_LENGTH = 16384;\n"
     "\n"
     "// pluma: the report as the SFU takes it: these fields and no other, `seq` counting the reports of this join\n"
     "// from 1. Past the size limit the senders decrypted longest ago go first. Every value is a number, a hex\n"
     "// string or a name, so the length of the JSON is its size in bytes.\n"
     "function serializeE2eStatusReport(seq: number, report: E2eStatusReportFields): string {\n"
     "  const senders = report.senders.map(({user, ok, unknownEpoch, tooOld, duplicate, failed, lastOkMs}) => {\n"
     "    return {user, ok, unknownEpoch, tooOld, duplicate, failed, lastOkMs};\n"
     "  });\n"
     "  for(;;) {\n"
     "    const json = JSON.stringify({\n"
     "      colibriClass: 'PlumaE2EStatus',\n"
     "      v: 1,\n"
     "      seq,\n"
     "      height: report.height,\n"
     "      lastBlock: report.lastBlock,\n"
     "      offset0: report.offset0,\n"
     "      offset1: report.offset1,\n"
     "      error: report.error,\n"
     "      sendEpochs: report.sendEpochs,\n"
     "      decryptEpochs: report.decryptEpochs,\n"
     "      unknownEpochs: report.unknownEpochs,\n"
     "      encrypted: report.encrypted,\n"
     "      encryptFailed: report.encryptFailed,\n"
     "      senders\n"
     "    });\n"
     "    if(json.length <= E2E_STATUS_REPORT_MAX_LENGTH || !senders.length) return json;\n"
     "    let oldest = 0;\n"
     "    for(let i = 1; i < senders.length; ++i) {\n"
     "      if(senders[i].lastOkMs > senders[oldest].lastOkMs) oldest = i;\n"
     "    }\n"
     "    senders.splice(oldest, 1);\n"
     "  }\n"
     "}\n"),
    (GROUP_CALL_CONNECTION,
     "import {InputGroupCall} from '@layer';\n",
     "import {InputGroupCall} from '@layer';\n"
     "import type {E2eStatusReportFields} from '@lib/calls/e2e/encryptWorkerProtocol';\n"),
    (GROUP_CALL_CONNECTION,
     "  private updateConstraintsTimeout: number;\n",
     "  private updateConstraintsTimeout: number;\n"
     "  private e2eStatusReportInterval: number;\n"
     "  private e2eStatusReportSeq = 0;\n"),
    (GROUP_CALL_CONNECTION,
     "    dataChannel.addEventListener('open', () => {\n"
     "      this.maybeUpdateRemoteVideoConstraints();\n"
     "    });\n"
     "\n"
     "    dataChannel.addEventListener('close', () => {\n"
     "      this.clearUpdateConstraintsInterval();\n"
     "    });\n",
     "    dataChannel.addEventListener('open', () => {\n"
     "      this.maybeUpdateRemoteVideoConstraints();\n"
     "      this.startE2eStatusReports();\n"
     "    });\n"
     "\n"
     "    dataChannel.addEventListener('close', () => {\n"
     "      this.clearUpdateConstraintsInterval();\n"
     "      this.stopE2eStatusReports();\n"
     "    });\n"),
    (GROUP_CALL_CONNECTION,
     "    this.clearUpdateConstraintsInterval();\n    this.senderVideoConstraint.dispose();\n    super.closeConnection();\n",
     "    this.clearUpdateConstraintsInterval();\n    this.stopE2eStatusReports();\n"
     "    this.senderVideoConstraint.dispose();\n    super.closeConnection();\n"),
    (GROUP_CALL_CONNECTION,
     "  protected onDataChannelMessage(message: Record<string, unknown>) {\n",
     "  // pluma: the state of the call's end-to-end encryption for the SFU, over the main connection's data channel\n"
     "  // while it is open (colibriClass \"PlumaE2EStatus\" v1, ADR 0060 §5 of the server): heights, cursors, epochs\n"
     "  // and counters, never a key, a nonce, the emoji or a frame. The server sees from it whose keys went out of\n"
     "  // step. A report is taken from the worker only while the channel is open: what is not taken goes in the\n"
     "  // next one.\n"
     "  private startE2eStatusReports() {\n"
     "    if(this.type !== 'main' || !this.groupCall?.e2e || this.e2eStatusReportInterval) {\n"
     "      return;\n"
     "    }\n"
     "\n"
     "    this.e2eStatusReportInterval = window.setInterval(() => {\n"
     "      if(this.dataChannel?.readyState !== 'open') return;\n"
     "      this.groupCall.takeE2eStatusReport().then((report) => {\n"
     "        if(!report || this.dataChannel?.readyState !== 'open') return;\n"
     "        this.dataChannel.send(serializeE2eStatusReport(++this.e2eStatusReportSeq, report));\n"
     "      }).catch((err) => {\n"
     "        this.log.warn('e2e status report failed', err);\n"
     "      });\n"
     "    }, E2E_STATUS_REPORT_INTERVAL_MS);\n"
     "  }\n"
     "\n"
     "  private stopE2eStatusReports() {\n"
     "    if(this.e2eStatusReportInterval) {\n"
     "      clearInterval(this.e2eStatusReportInterval);\n"
     "      this.e2eStatusReportInterval = undefined;\n"
     "    }\n"
     "  }\n"
     "\n"
     "  protected onDataChannelMessage(message: Record<string, unknown>) {\n"),
    # The report's requests, its shape, and what the worker counts for it.
    (E2E_PROTOCOL,
     "  | {kind: 'getStatus'; id: number}\n",
     "  | {kind: 'getStatus'; id: number}\n"
     f"  // pluma: the status report of the encryption and rule 4 of the self-healing {_ADR}\n"
     "  | {kind: 'takeE2eReport'; id: number}\n"
     "  | {kind: 'isDecryptStalled'; id: number}\n"),
    (E2E_PROTOCOL,
     "export interface OutboundBroadcast {\n",
     "// pluma: what the client tells the SFU of the call's encryption, over the data channel every 5 s\n"
     "// (PlumaE2EStatus v1, ADR 0060 §5 of the server; the same for every Pluma client). The frame counters and the\n"
     "// epoch lists are what happened since the last report; the other fields are current values. Epochs and blocks\n"
     "// go as the first 8 bytes of their hash in hex, which the server can compute anyway; no key, nonce, emoji or\n"
     "// frame goes in.\n"
     "export interface E2eSenderReport {\n"
     "  // the sender's user_id\n"
     "  user: number;\n"
     "  // their frames decrypted, and the ones that were not: the frame names no active epoch of ours (tde2e\n"
     "  // Decrypt_UnknownEpoch), it is older than the replay window (\"Message is too old\"), it came already\n"
     "  // (\"Message is already processed\"), anything else\n"
     "  ok: number;\n"
     "  unknownEpoch: number;\n"
     "  tooOld: number;\n"
     "  duplicate: number;\n"
     "  failed: number;\n"
     "  // milliseconds from their last frame decrypted to the report, -1 when none was\n"
     "  lastOkMs: number;\n"
     "}\n"
     "\n"
     "// The worker's part of the report.\n"
     "export interface E2eStatusReport {\n"
     "  // the height of sub-chain 0 applied, -1 without a state (a failed call)\n"
     "  height: number;\n"
     "  // the hash of the block at that height, the block as the server keeps it (the local form, its hash is\n"
     "  // tde2e's own), '' without a state\n"
     "  lastBlock: string;\n"
     "  // the tde2e code (e2e_errors.h) of the sticky failure, 0 while the call works\n"
     "  error: number;\n"
     "  // the epochs the last frame encrypted names: what this client encrypts with now (at most 15)\n"
     "  sendEpochs: string[];\n"
     "  // the epochs named by frames decrypted (at most 15), and by frames failed with Decrypt_UnknownEpoch (the\n"
     "  // first 8)\n"
     "  decryptEpochs: string[];\n"
     "  unknownEpochs: string[];\n"
     "  // frames of this client's streams encrypted, and not\n"
     "  encrypted: number;\n"
     "  encryptFailed: number;\n"
     "  // the senders a frame came from, by user (at most 100)\n"
     "  senders: E2eSenderReport[];\n"
     "}\n"
     "\n"
     "// The whole report but its framing: the worker's part and the cursors the two sub-chains are polled from\n"
     "// (offset1 is the broadcasts' cursor).\n"
     "export type E2eStatusReportFields = E2eStatusReport & {offset0: number; offset1: number};\n"
     "\n"
     "export interface OutboundBroadcast {\n"),
    (E2E_PROTOCOL,
     "  getStatus: CallStatusSnapshot;\n",
     "  getStatus: CallStatusSnapshot;\n  takeE2eReport: E2eStatusReport;\n  isDecryptStalled: boolean;\n"),
    (E2E_HOST,
     "  public getStatus(): Promise<RequestResultMap['getStatus']> {\n    return this.invoke('getStatus');\n  }\n",
     "  public getStatus(): Promise<RequestResultMap['getStatus']> {\n    return this.invoke('getStatus');\n  }\n"
     "\n"
     f"  // pluma: the status report of the encryption, which starts its counters again {_ADR}\n"
     "  public takeE2eReport(): Promise<RequestResultMap['takeE2eReport']> {\n"
     "    return this.invoke('takeE2eReport');\n"
     "  }\n"
     "\n"
     f"  // pluma: rule 4 of the self-healing {_ADR}\n"
     "  public isDecryptStalled(): Promise<RequestResultMap['isDecryptStalled']> {\n"
     "    return this.invoke('isDecryptStalled');\n"
     "  }\n"),
    (E2E_HOST,
     "    args?: K extends 'createKey' | 'pullOutbound' | 'getStatus' | 'commitRejoinBlock' | 'destroy' ?\n",
     "    args?: K extends 'createKey' | 'pullOutbound' | 'getStatus' | 'takeE2eReport' | 'isDecryptStalled' |\n"
     "      'commitRejoinBlock' | 'destroy' ?\n"),
    (E2E_CALL,
     "  public getLastBlockHash(): Uint8Array {\n    this.checkStatus();\n    return new Uint8Array(this.state.lastBlockHash);\n  }\n",
     "  public getLastBlockHash(): Uint8Array {\n    this.checkStatus();\n    return new Uint8Array(this.state.lastBlockHash);\n  }\n"
     "\n"
     "  // pluma: the hashes of the active epochs, which tell the status report of the encryption a frame that names\n"
     f"  // none of ours from one whose key of ours failed {_ADR}\n"
     "  public getEpochHashes(): Uint8Array[] {\n"
     "    this.checkStatus();\n"
     "    return this.epochs.map((epoch) => new Uint8Array(epoch.epochHash));\n"
     "  }\n"),
    (E2E_WORKER,
     "import {ensureCryptoReady, randomBytes} from './crypto';\n"
     "import type {CallStatusSnapshot, HostRequest, HostResponse, WorkerEvent} from './encryptWorkerProtocol';\n",
     "import {bytesToHex, ensureCryptoReady, randomBytes} from './crypto';\n"
     "import type {\n"
     "  CallStatusSnapshot,\n"
     "  E2eSenderReport,\n"
     "  E2eStatusReport,\n"
     "  HostRequest,\n"
     "  HostResponse,\n"
     "  WorkerEvent\n"
     "} from './encryptWorkerProtocol';\n"),
    (E2E_WORKER,
     "    case 'getStatus':\n      return snapshot();\n",
     "    case 'getStatus':\n      return snapshot();\n"
     "\n"
     "    case 'takeE2eReport':\n"
     "      if(!call) throw new Error('takeE2eReport: not initialized');\n"
     "      return takeE2eReport();\n"
     "\n"
     "    case 'isDecryptStalled':\n"
     "      return isDecryptStalled();\n"),
    (E2E_WORKER,
     "      pendingRejoinBlock = undefined;\n      ssrcToUser.clear();\n      return undefined;\n",
     "      pendingRejoinBlock = undefined;\n      ssrcToUser.clear();\n      resetE2eReport();\n      return undefined;\n"),
    (E2E_WORKER,
     "const decryptErrFrames = new Map<number, number>();\n",
     "const decryptErrFrames = new Map<number, number>();\n"
     "\n"
     "// pluma: the counters of the status report (E2eStatusReport, ADR 0060 §5 of the server) of the call this\n"
     "// worker holds, and what rule 4 of the self-healing reads (isDecryptStalled). The frame counters and the epoch\n"
     "// lists are since the last report, which takes them; per sender also when a frame of theirs last came, last\n"
     "// decrypted, and since when theirs fail. Times are performance.now(), as the epochs' own.\n"
     "const E2E_REPORT_MAX_EPOCHS = 15;\n"
     "const E2E_REPORT_MAX_UNKNOWN_EPOCHS = 8;\n"
     "const E2E_REPORT_MAX_SENDERS = 100;\n"
     "// rule 4 of the self-healing: frames came for this long and none decrypted (Web K's own sync watchdog waits\n"
     "// as long, E2E_SYNC_STALL_MS of groupCallInstance.ts)\n"
     "const E2E_DECRYPT_STALL_MS = 15000;\n"
     "// The tde2e codes (tde2e/td/e2e/e2e_errors.h) of the errors this port fails a call with, by the code its\n"
     "// BlockchainError (blockchain.ts) and CallError (call.ts) carry; any other is UnknownError.\n"
     "const TDE2E_ERROR_CODES: {[code: string]: number} = {\n"
     "  NO_CHANGES: 201,\n"
     "  INVALID_SIGNATURE: 202,\n"
     "  PREVIOUS_BLOCK_HASH_MISMATCH: 203,\n"
     "  HEIGHT_MISMATCH: 204,\n"
     "  INVALID_STATE_PROOF: 205,\n"
     "  NO_PERMISSIONS: 207,\n"
     "  INVALID_GROUP_STATE: 208,\n"
     "  INVALID_SHARED_KEY: 209,\n"
     "  NOT_PARTICIPANT: 300,\n"
     "  WRONG_USER_ID: 301,\n"
     "  CALL_FAILED: 601\n"
     "};\n"
     "const TDE2E_UNKNOWN_ERROR = 100;\n"
     "type SenderCounters = Omit<E2eSenderReport, 'user' | 'lastOkMs'> & {\n"
     "  lastFrameAt?: number;\n"
     "  lastOkAt?: number;\n"
     "  failingSince?: number;\n"
     "};\n"
     "const senderCounters = new Map<bigint, SenderCounters>();\n"
     "const decryptEpochs = new Set<string>();\n"
     "const unknownEpochs = new Set<string>();\n"
     "let sendEpochs: string[] = [];\n"
     "let encryptedFrames = 0;\n"
     "let encryptFailedFrames = 0;\n"
     "\n"
     "function senderCountersOf(userId: bigint): SenderCounters {\n"
     "  let counters = senderCounters.get(userId);\n"
     "  if(!counters) {\n"
     "    counters = {ok: 0, unknownEpoch: 0, tooOld: 0, duplicate: 0, failed: 0};\n"
     "    senderCounters.set(userId, counters);\n"
     "  }\n"
     "  return counters;\n"
     "}\n"
     "\n"
     "// The first 8 bytes of the epoch hashes a frame names in its header_a, read the way decryptPacket (call.ts)\n"
     "// reads them: the length of the unencrypted prefix in the last 4 bytes, after the prefix the head with the\n"
     "// number of epochs in its low byte, then a 32-byte hash per epoch.\n"
     "function frameEpochHashPrefixes(packet: Uint8Array): string[] {\n"
     "  if(packet.length < 8) return [];\n"
     "  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);\n"
     "  const bodyEnd = packet.length - 4;\n"
     "  const prefixLength = view.getUint32(bodyEnd, true);\n"
     "  if(prefixLength > bodyEnd - 4) return [];\n"
     "  const epochsN = view.getUint32(prefixLength, true) & 0xff;\n"
     "  const prefixes: string[] = [];\n"
     "  for(let i = 0, offset = prefixLength + 4; i < epochsN && offset + 32 <= bodyEnd; ++i, offset += 32) {\n"
     "    prefixes.push(view.getUint32(offset).toString(16).padStart(8, '0') +\n"
     "      view.getUint32(offset + 4).toString(16).padStart(8, '0'));\n"
     "  }\n"
     "  return prefixes;\n"
     "}\n"
     "\n"
     "function addEpochs(epochs: Set<string>, prefixes: string[], limit: number): void {\n"
     "  for(const prefix of prefixes) {\n"
     "    if(epochs.size >= limit) return;\n"
     "    epochs.add(prefix);\n"
     "  }\n"
     "}\n"
     "\n"
     "// The hash prefixes of our active epochs; none once the call is gone or failed.\n"
     "function ownEpochHashPrefixes(): Set<string> {\n"
     "  try {\n"
     "    return new Set((call?.getEpochHashes() ?? []).map((hash) => bytesToHex(hash.subarray(0, 8))));\n"
     "  } catch{\n"
     "    return new Set();\n"
     "  }\n"
     "}\n"
     "\n"
     "function countEncrypted(encrypted: Uint8Array | undefined): void {\n"
     "  if(!encrypted) {\n"
     "    ++encryptFailedFrames;\n"
     "    return;\n"
     "  }\n"
     "\n"
     "  ++encryptedFrames;\n"
     "  const prefixes = frameEpochHashPrefixes(encrypted);\n"
     "  if(prefixes.length !== sendEpochs.length || prefixes.some((prefix, i) => prefix !== sendEpochs[i])) {\n"
     "    sendEpochs = prefixes.slice(0, E2E_REPORT_MAX_EPOCHS);\n"
     "  }\n"
     "}\n"
     "\n"
     "function countDecrypted(fromUserId: bigint, packet: Uint8Array): void {\n"
     "  const counters = senderCountersOf(fromUserId);\n"
     "  ++counters.ok;\n"
     "  counters.lastFrameAt = counters.lastOkAt = performance.now();\n"
     "  counters.failingSince = undefined;\n"
     "  addEpochs(decryptEpochs, frameEpochHashPrefixes(packet), E2E_REPORT_MAX_EPOCHS);\n"
     "}\n"
     "\n"
     "// By the words of decryptPacket and ReplayState.checkAndMark (call.ts). decryptPacket says \"no matching active\n"
     "// epoch\" also when a frame names an epoch of ours whose key does not open its header; tde2e fails that one on\n"
     "// the key (Call::decrypt, Decrypt_UnknownEpoch only when no epoch matched), and so does the report.\n"
     "function countDecryptError(fromUserId: bigint, err: unknown, packet: Uint8Array): void {\n"
     "  const counters = senderCountersOf(fromUserId);\n"
     "  const now = counters.lastFrameAt = performance.now();\n"
     "  const message = (err as Error)?.message || '';\n"
     "  if(/^replay: seqno \\d+ older than window /.test(message)) {\n"
     "    ++counters.tooOld;\n"
     "    return;\n"
     "  }\n"
     "  if(/^replay: seqno \\d+ already seen$/.test(message)) {\n"
     "    ++counters.duplicate;\n"
     "    return;\n"
     "  }\n"
     "\n"
     "  counters.failingSince ??= now;\n"
     "  if(message === 'decryptPacket: no matching active epoch') {\n"
     "    const named = frameEpochHashPrefixes(packet);\n"
     "    const own = ownEpochHashPrefixes();\n"
     "    if(!named.some((prefix) => own.has(prefix))) {\n"
     "      ++counters.unknownEpoch;\n"
     "      addEpochs(unknownEpochs, named, E2E_REPORT_MAX_UNKNOWN_EPOCHS);\n"
     "      return;\n"
     "    }\n"
     "  }\n"
     "  ++counters.failed;\n"
     "}\n"
     "\n"
     "function tde2eErrorCode(error: Error): number {\n"
     "  const code = /^([A-Z_]+): /.exec(error.message)?.[1];\n"
     "  return (code && TDE2E_ERROR_CODES[code]) || TDE2E_UNKNOWN_ERROR;\n"
     "}\n"
     "\n"
     "// The report, which starts the counters and the epoch lists again.\n"
     "function takeE2eReport(): E2eStatusReport {\n"
     "  const failure = call.getStatus();\n"
     "  const now = performance.now();\n"
     "  const senders: E2eSenderReport[] = [];\n"
     "  for(const [userId, counters] of senderCounters) {\n"
     "    const {ok, unknownEpoch, tooOld, duplicate, failed, lastOkAt} = counters;\n"
     "    if(!(ok + unknownEpoch + tooOld + duplicate + failed)) continue;\n"
     "    senders.push({\n"
     "      user: Number(userId),\n"
     "      ok,\n"
     "      unknownEpoch,\n"
     "      tooOld,\n"
     "      duplicate,\n"
     "      failed,\n"
     "      lastOkMs: lastOkAt === undefined ? -1 : Math.round(now - lastOkAt)\n"
     "    });\n"
     "    counters.ok = counters.unknownEpoch = counters.tooOld = counters.duplicate = counters.failed = 0;\n"
     "  }\n"
     "  senders.sort((a, b) => a.user - b.user);\n"
     "  senders.splice(E2E_REPORT_MAX_SENDERS);\n"
     "\n"
     "  const report: E2eStatusReport = {\n"
     "    height: failure ? -1 : call.getHeight(),\n"
     "    lastBlock: failure ? '' : bytesToHex(call.getLastBlockHash().subarray(0, 8)),\n"
     "    error: failure ? tde2eErrorCode(failure) : 0,\n"
     "    sendEpochs: sendEpochs.slice(),\n"
     "    decryptEpochs: [...decryptEpochs],\n"
     "    unknownEpochs: [...unknownEpochs],\n"
     "    encrypted: encryptedFrames,\n"
     "    encryptFailed: encryptFailedFrames,\n"
     "    senders\n"
     "  };\n"
     "  decryptEpochs.clear();\n"
     "  unknownEpochs.clear();\n"
     "  encryptedFrames = encryptFailedFrames = 0;\n"
     "  return report;\n"
     "}\n"
     "\n"
     "// Rule 4 of the self-healing (ADR 0060 §5 of the server): frames came from senders in the last\n"
     "// E2E_DECRYPT_STALL_MS, and every one of them has failed for that long without a frame decrypted.\n"
     "function isDecryptStalled(): boolean {\n"
     "  if(!call || call.getStatus()) return false;\n"
     "  const now = performance.now();\n"
     "  let sending = false;\n"
     "  for(const {lastFrameAt, failingSince} of senderCounters.values()) {\n"
     "    if(lastFrameAt === undefined || now - lastFrameAt > E2E_DECRYPT_STALL_MS) continue;\n"
     "    if(failingSince === undefined || now - failingSince < E2E_DECRYPT_STALL_MS) return false;\n"
     "    sending = true;\n"
     "  }\n"
     "  return sending;\n"
     "}\n"
     "\n"
     "function resetE2eReport(): void {\n"
     "  senderCounters.clear();\n"
     "  decryptEpochs.clear();\n"
     "  unknownEpochs.clear();\n"
     "  sendEpochs = [];\n"
     "  encryptedFrames = encryptFailedFrames = 0;\n"
     "}\n"),
    (E2E_WORKER,
     "    frame.data = toFrameData(encrypted);\n    return frame;\n  } catch{\n    return undefined;\n  }\n}\n",
     "    countEncrypted(encrypted); // pluma: for the status report, before the frame takes the bytes\n"
     "    frame.data = toFrameData(encrypted);\n    return frame;\n  } catch{\n"
     "    countEncrypted(undefined); // pluma: for the status report\n"
     "    return undefined;\n  }\n}\n"),
    (E2E_WORKER,
     "    frame.data = toFrameData(decrypted);\n    // Recovered — let a later error on this SSRC report afresh.\n",
     "    countDecrypted(fromUserId, encrypted); // pluma: for the status report\n"
     "    frame.data = toFrameData(decrypted);\n"
     "    // Recovered — let a later error on this SSRC report afresh.\n"),
    (E2E_WORKER,
     "  } catch(err) {\n    const message = (err as Error)?.message?.slice(0, 80) || '';\n",
     "  } catch(err) {\n"
     "    countDecryptError(fromUserId, err, new Uint8Array(frame.data)); // pluma: for the status report\n"
     "    const message = (err as Error)?.message?.slice(0, 80) || '';\n"),
    # Into a chat's call: not without RTCRtpScriptTransform, and not as a channel.
    (IM_MANAGER,
     "    return this.callTransitions.run(async() => {\n"
     "      const chatId = peerId.toChatId();\n"
     "      const hasRights = await managers.appChatsManager.hasRights(chatId, 'manage_call');\n",
     "    return this.callTransitions.run(async() => {\n"
     f"      // pluma: every group call is end-to-end {_ADR}; a browser that cannot encrypt frames\n"
     "      // (no RTCRtpScriptTransform) is told so, as for a conference, and starts or joins nothing.\n"
     "      if(!IS_CONFERENCE_CALL_SUPPORTED) {\n"
     "        toastNew({langPackKey: 'ConferenceCall.Unsupported'});\n"
     "        return;\n"
     "      }\n"
     "\n"
     "      const chatId = peerId.toChatId();\n"
     "      const hasRights = await managers.appChatsManager.hasRights(chatId, 'manage_call');\n"),
    (IM_MANAGER,
     "      const isLive = !!call.pFlags.rtmp_stream;\n"
     "      if(!isLive && !IS_GROUP_CALL_SUPPORTED) {\n"
     "        return;\n"
     "      }\n",
     f"      // pluma: no RTMP streams {_ADR}: a link to one leads nowhere (joinLiveStream). Every\n"
     "      // other call is end-to-end, which a browser without RTCRtpScriptTransform cannot join: it says so.\n"
     "      if(call.pFlags.rtmp_stream) {\n"
     "        toastNew({langPackKey: 'Error.AnError'});\n"
     "        return;\n"
     "      }\n"
     "\n"
     "      if(!IS_GROUP_CALL_SUPPORTED) {\n"
     "        return;\n"
     "      }\n"
     "\n"
     "      if(!IS_CONFERENCE_CALL_SUPPORTED) {\n"
     "        toastNew({langPackKey: 'ConferenceCall.Unsupported'});\n"
     "        return;\n"
     "      }\n"),
    (IM_MANAGER,
     "        leaveCurrentCall = await this.confirmLeavingCurrentCall(peerId, isLive ? 'Live' : 'Voice');\n",
     "        leaveCurrentCall = await this.confirmLeavingCurrentCall(peerId, 'Voice');\n"),
    (IM_MANAGER,
     "      const confirm = !leaveCurrentCall;\n"
     "      if(isLive) {\n"
     "        if(confirm && !(await confirmGroupCallJoin(account, peerId, call.title))) {\n"
     "          return;\n"
     "        }\n"
     "\n"
     "        await leaveCurrentCall?.();\n"
     "        await this.watchLiveStream(peerId, account, call.id);\n"
     "        return;\n"
     "      }\n",
     "      const confirm = !leaveCurrentCall;\n"),
    (IM_MANAGER,
     "  public joinLiveStream(peerId: PeerId): Promise<void> {\n"
     "    // * the account the stream is watched on: the tab can switch to another while this waits its turn\n"
     "    const account = captureCallAccount(this.managers);\n"
     "    return this.callTransitions.run(async() => {\n"
     "      await this.discardCurrentCall(peerId, 'Live');\n"
     "      await this.watchLiveStream(peerId, account);\n"
     "    });\n"
     "  }\n"
     "\n"
     "  // * `callId`: the stream asked for, when only that one will do (see rtmpCallsController.joinCall)\n"
     "  private async watchLiveStream(peerId: PeerId, account: CallAccount, callId?: GroupCallId) {\n"
     "    try {\n"
     "      await rtmpCallsController.joinCall(peerId.toChatId(), account, callId);\n"
     "    } catch(err) {\n"
     "      console.error(err);\n"
     "      toastNew({\n"
     "        langPackKey: 'Error.AnError'\n"
     "      });\n"
     "      return;\n"
     "    }\n"
     "\n"
     "    try {\n"
     "      await openRtmpCallViewer(peerId);\n"
     "    } catch(err) {\n"
     "      this.log.error('opening RTMP viewer failed', err);\n"
     "      toastNew({langPackKey: 'Error.AnError'});\n"
     "    }\n"
     "  }\n",
     f"  // pluma: no RTMP streams {_ADR}: a stream's parts come from the server unencrypted, so\n"
     "  // none is watched and the call the user is in is not left for one. The server starts none and marks no\n"
     "  // call as one; the ways in went with IS_LIVE_STREAM_SUPPORTED.\n"
     "  public joinLiveStream(peerId: PeerId): Promise<void> {\n"
     "    toastNew({langPackKey: 'Error.AnError'});\n"
     "    return Promise.resolve();\n"
     "  }\n"),
    (IM_MANAGER,
     "import openRtmpCallViewer from '@lib/calls/openRtmpCallViewer';\n",
     ""),
    (JOIN_AS,
     "  const {account, peerId, hasCall} = options;\n"
     "  const {accountNumber, managers, myId} = account;\n",
     "  const {account, peerId} = options;\n"
     "  const {myId} = account;\n"),
    (JOIN_AS,
     "  let joinAs: GroupCallJoinAsOptions;\n"
     "  try {\n"
     "    joinAs = await managers.appGroupCallsManager.getGroupCallJoinAs(peerId);\n"
     "  } catch(err) {\n"
     "    // tdesktop requestList: a failed request joins as the account\n"
     "    console.error('group call join-as list failed', err);\n"
     "    return confirmed(myId);\n"
     "  }\n"
     "\n"
     "  if(!shouldAskGroupCallJoinAs(joinAs, myId, hasCall)) {\n"
     "    return confirmed(joinAs.peerIds.length ? joinAs.defaultPeerId : myId);\n"
     "  }\n"
     "\n"
     "  const isBroadcast = await managers.appChatsManager.isBroadcast(peerId.toChatId());\n"
     "  // * the peers to pick are the joining account's, whichever the tab went to while the list loaded\n"
     "  await showCallAccount(accountNumber);\n"
     "  const chosen = await pickGroupCallJoinAs({\n"
     "    joinAs,\n"
     "    selected: joinAs.defaultPeerId,\n"
     "    context: hasCall ? 'join' : 'create',\n"
     "    isBroadcast,\n"
     "    myId\n"
     "  });\n"
     "\n"
     "  if(chosen !== undefined) {\n"
     "    saveGroupCallJoinAs(managers, peerId, chosen, joinAs);\n"
     "  }\n"
     "\n"
     "  return chosen;\n"
     "}\n",
     f"  // pluma: every group call is end-to-end {_ADR}, and a member of its chain is a user: the\n"
     "  // account joins, nobody is asked who to be and no choice is saved for the chat.\n"
     "  return confirmed(myId);\n"
     "}\n"),
    (CALL_SETTINGS,
     "    const isVideoChat = !!groupCallInstance && !groupCallInstance.e2e;\n",
     "    const isVideoChat = !!groupCallInstance && !groupCallInstance.isConference;\n"),
    (CALL_SETTINGS,
     "      managers.appGroupCallsManager.getGroupCallJoinAs(chatId.toPeerId(true)).then(setJoinAsOptions, (err) => {\n"
     "        console.error('group call join-as list failed', err);\n"
     "      });\n",
     f"      // pluma: no \"Display me as...\": a group call is joined as the account {_ADR}.\n"),
    # The interface of a conference, which a chat's end-to-end call does not take.
    (GROUP_CALL_POPUP,
     "    if(!instance.e2e) {\n      updateCanInviteMembers();\n",
     "    if(!instance.isConference) {\n      updateCanInviteMembers();\n"),
    (GROUP_CALL_POPUP,
     "      if(instance.e2e) return {\n        addPeople: () => void onInviteClick('conference'),\n",
     "      if(instance.isConference) return {\n        addPeople: () => void onInviteClick('conference'),\n"),
    (GROUP_CALL_POPUP,
     "        const canManage = instance.e2e ? false :\n",
     "        const canManage = instance.isConference ? false :\n"),
    (GROUP_CALL_POPUP,
     "        const canManage = !instance.e2e &&\n",
     "        const canManage = !instance.isConference &&\n"),
    (GROUP_CALL_PARTICIPANTS,
     "  private async canManage() {\n    if(this.instance.e2e) {\n",
     "  private async canManage() {\n    if(this.instance.isConference) {\n"),
    (GROUP_CALL_PARTICIPANTS,
     "  private async canRemoveParticipant(peerId: PeerId) {\n    if(this.instance.e2e) {\n",
     "  private async canRemoveParticipant(peerId: PeerId) {\n    if(this.instance.isConference) {\n"),
    (GROUP_CALL_PARTICIPANTS,
     "    const isConference = !!instance.e2e;\n",
     "    const isConference = instance.isConference;\n"),
    (SHARE_INVITE,
     "    if(instance.e2e) {\n      // A conference link is handed over in the Call Link box",
     "    if(instance.isConference) {\n      // A conference link is handed over in the Call Link box"),
    # Leaving a chat's call for another asks about the chat's video chat, not about a conference.
    (IM_MANAGER,
     "    const fromType = currentCall.e2e ? 'Conference' : 'Voice';\n",
     f"    // pluma: a chat's video chat is end-to-end too {_ADR} and keeps its chat: only a conference\n"
     "    // is left as one\n"
     "    const fromType = currentCall.isConference ? 'Conference' : 'Voice';\n"),
    # No RTMP streams.
    (LIVE_STREAM_SUPPORT,
     "import Modes from '@config/modes';\n\nconst IS_LIVE_STREAM_SUPPORTED = 'serviceWorker' in navigator && !Modes.noServiceWorker;\n",
     f"// pluma: no RTMP streams {_ADR}: their parts come from the server unencrypted. Off, the\n"
     "// client offers to start none (\"Stream With...\" of the chat's menu), shows none to watch (the live plate, a\n"
     "// profile's action) and sets up no RTMP player (appDialogsManager).\n"
     "const IS_LIVE_STREAM_SUPPORTED = false;\n"),
    # No recording: the server does not serve phone.toggleGroupCallRecord. A chat's call has no recording entry in
    # Web K; the RTMP player's menu had the only ones.
    (RTMP_VIEWER,
     "          }, {\n"
     "            icon: 'radioon',\n"
     "            text: 'Rtmp.MediaViewer.Menu.StartRecording',\n"
     "            verify: () => getCall()?.admin && !getCall().call.pFlags.record_video_active,\n"
     "            onClick: () => showRtmpRecordPopup()\n"
     "          }, {\n"
     "            icon: 'radiooff',\n"
     "            text: 'Rtmp.MediaViewer.Menu.StopRecording',\n"
     "            verify: () => getCall()?.admin && getCall().call.pFlags.record_video_active,\n"
     "            onClick: () => {\n"
     "              const call = getCall();\n"
     "              if(!call) return;\n"
     "              this.managers.appGroupCallsManager.stopRecording(call.inputCall).catch(() => {\n"
     "                toastNew({\n"
     "                  langPackKey: 'Error.AnError'\n"
     "                });\n"
     "              });\n"
     "            }\n"
     "          }, {\n"
     "            icon: 'settings',\n",
     "          }, {\n"
     f"            // pluma: no recording, phone.toggleGroupCallRecord is not served {_ADR}\n"
     "            icon: 'settings',\n"),
    (RTMP_VIEWER, "import {showRtmpRecordPopup} from '@components/rtmp/recordPopup';\n", ""),
    # A join CONF_WRITE_CHAIN_INVALID refuses goes again on the last block: 10 refusals in a row count only when
    # the last block stayed the same, and while it moves the join goes on, for 100 attempts at most. The join
    # remembers the last block its own was built on (joinConferenceAttempt), the connection compares.
    (GROUP_CALLS,
     "    const initialOffsets: Partial<{0: number; 1: number}> = {};\n",
     "    const initialOffsets: Partial<{0: number; 1: number}> = {};\n"
     "    // pluma: the chain's last block the join's own block was built on, none on an empty chain: the\n"
     "    // connection tells by it a refusal of a chain that moves from one of a chain that stands (ADR 0060 §5\n"
     "    // of the server)\n"
     "    let joinChainHead: Uint8Array | undefined;\n"),
    (GROUP_CALLS,
     "      initialOffsets[0] = head.nextOffset;\n      return head.block ?\n",
     "      initialOffsets[0] = head.nextOffset;\n      joinChainHead = head.block;\n      return head.block ?\n"),
    (GROUP_CALLS,
     "      initialOffsets[0] = head.nextOffset;\n      if(!head.block) {\n",
     "      initialOffsets[0] = head.nextOffset;\n      joinChainHead = head.block;\n      if(!head.block) {\n"),
    (GROUP_CALLS,
     "        rebuildBlock: rebuildJoinBlock,\n",
     "        rebuildBlock: rebuildJoinBlock,\n        chainHead: () => joinChainHead,\n"),
    (GROUP_CALLS,
     "    rebuildBlock?: () => Promise<Uint8Array>;\n",
     "    rebuildBlock?: () => Promise<Uint8Array>;\n"
     "    // pluma: the chain's last block the join's block was built on, the one rebuildBlock read last\n"
     "    chainHead?: () => Uint8Array | undefined;\n"),
    (GROUP_CALLS,
     "          e2eRebuildBlock: opts.rebuildBlock,\n",
     "          e2eRebuildBlock: opts.rebuildBlock,\n          e2eChainHead: opts.chainHead,\n"),
    (GROUP_CALL_CONNECTION,
     "import forEachReverse from '@helpers/array/forEachReverse';\n",
     "import forEachReverse from '@helpers/array/forEachReverse';\nimport bytesCmp from '@helpers/bytes/bytesCmp';\n"),
    (GROUP_CALL_CONNECTION,
     "    e2eRebuildBlock?: () => Promise<Uint8Array>,\n",
     "    e2eRebuildBlock?: () => Promise<Uint8Array>,\n"
     "    // pluma: the chain's last block the join's block was built on, read again by e2eRebuildBlock; none on an\n"
     "    // empty chain. Whether it changed after a refusal decides whether the refusal counts (ADR 0060 §5 of the\n"
     "    // server).\n"
     "    e2eChainHead?: () => Uint8Array | undefined,\n"),
    (GROUP_CALL_CONNECTION,
     "        e2eRebuildBlock: undefined,\n        e2eCommitRebuiltBlock: undefined,\n",
     "        e2eRebuildBlock: undefined,\n        e2eChainHead: undefined,\n        e2eCommitRebuiltBlock: undefined,\n"),
    (GROUP_CALL_CONNECTION,
     "    this.options.e2eRebuildBlock = undefined;\n",
     "    this.options.e2eRebuildBlock = undefined;\n    this.options.e2eChainHead = undefined;\n"),
    (GROUP_CALL_CONNECTION,
     "    // only the `block` field changes per attempt. Caps at 5 retries to bound\n"
     "    // pathological loops; tdlib doesn't cap but we're conservative.\n",
     "    // only the `block` field changes per attempt; how many attempts, the rule\n"
     "    // below says (pluma).\n"),
    (GROUP_CALL_CONNECTION,
     "    const maxRetries = 5;\n",
     "    // pluma: CONF_WRITE_CHAIN_INVALID repeats the join on the last block (ADR 0060 §5 of the server). A refusal\n"
     "    // counts toward 10 in a row only when the last block read after it is the one the refused block was built\n"
     "    // on: the chain stands, so the refusal is no race. While the chain moves, as when every member joins again\n"
     "    // at once after a restart of the SFU and one join a round goes through, the join goes on, for 100 attempts\n"
     "    // at most. Then it is the join's error. A join without e2eChainHead cannot see the chain move, and each\n"
     "    // of its refusals counts.\n"
     "    const maxStillRefusals = 10;\n"
     "    const maxAttempts = 100;\n"
     "    const chainHead = options.type === 'main' ? options.e2eChainHead : undefined;\n"
     "    let stillRefusals = 0;\n"),
    (GROUP_CALL_CONNECTION,
     "        if(!isChainRace || attempt >= maxRetries - 1) throw err;\n"
     "        if(!rebuildBlock) throw err;\n"
     "        const newBlock = await rebuildBlock();\n",
     "        if(!isChainRace || attempt >= maxAttempts - 1) throw err;\n"
     "        if(!rebuildBlock) throw err;\n"
     "        const refusedOn = chainHead?.();\n"
     "        const newBlock = await rebuildBlock();\n"
     "        const builtOn = chainHead?.();\n"
     "        const chainMoved = builtOn !== undefined && (refusedOn === undefined || !bytesCmp(refusedOn, builtOn));\n"
     "        stillRefusals = chainMoved ? 0 : stillRefusals + 1;\n"
     "        if(stillRefusals >= maxStillRefusals) throw err;\n"),
)

# What the edits rely on and do not change: the end-to-end join of a conference by an inputGroupCall with a chat,
# the browser check, the string it shows, the words the report sorts decryption errors by and the frame format it
# reads epoch hashes from, the errors' codes, and the switch's users that hide the ways into a stream.
E2E_GROUP_CALL_RELIES_ON = (
    (GROUP_CALLS, "        chatId: opts.chatId,\n        muted: opts.muted,\n        joinVideo: opts.joinVideo,\n"
                  "        transitionGeneration: opts.transitionGeneration,\n", 1),
    (GROUP_CALLS, "        chatId: opts.chatId ?? NULL_PEER_ID,\n", 1),
    (GROUP_CALLS, "      instance.attachE2e(opts.worker, opts.selfUserId, opts.initialOffsets);\n", 1),
    (GROUP_CALLS, "      const placeholderId = (opts.input && opts.input._ === 'inputGroupCall') ?\n", 1),
    (CONFERENCE_SUPPORT, "const IS_CONFERENCE_CALL_SUPPORTED = IS_CONFERENCE_CALL_ENABLED && IS_RTC_SCRIPT_TRANSFORM_SUPPORTED;\n", 1),
    ("src/lang.ts", "  'ConferenceCall.Unsupported': 'Encrypted group calls are not supported in this browser. "
                    "Open this call in a supported Telegram app.',\n", 1),
    (IM_MANAGER, "import IS_CONFERENCE_CALL_SUPPORTED from '@environment/conferenceCallSupport';\n", 1),
    (E2E_CALL, "    throw new Error('decryptPacket: no matching active epoch');\n", 1),
    (E2E_CALL, "    if(seqno <= oldest) throw new Error(`replay: seqno ${seqno} older than window (max ${window.max})`);\n", 1),
    (E2E_CALL, "    if(window.seen.has(seqno)) throw new Error(`replay: seqno ${seqno} already seen`);\n", 1),
    (E2E_CALL, "  const unencryptedPrefixLength = trailerReader.uint32();\n", 1),
    (E2E_CALL, "  const epochsN = head & 0xff;\n", 1),
    (E2E_CALL, "    super(`${code}: ${message}`);\n", 1),
    (E2E_BLOCKCHAIN, "    super(`${code}: ${message}`);\n", 1),
    ("src/components/chat/topbar.ts", "        text: 'Rtmp.Topbar.StreamWith',\n", 1),
    ("src/components/chat/topbar.ts", "        verify: () => IS_LIVE_STREAM_SUPPORTED\n", 1),
    ("src/components/chat/topbarPlates.ts",
     "  const live = IS_LIVE_STREAM_SUPPORTED ? createChatLivePlate(topbar, chat, managers) : undefined;\n", 1),
    ("src/components/peerProfile.tsx", "    return !isRtmp() || IS_LIVE_STREAM_SUPPORTED;\n", 1),
    ("src/lib/appDialogsManager.ts", "    if(IS_LIVE_STREAM_SUPPORTED) rtmpCallsController.construct(managers);\n", 1),
    # The self-healing: an instance's reasons reach the controller's rejoin, which pauses and toasts with these.
    (GROUP_CALL, "  private requestConferenceRecovery(reason: string): void {\n", 1),
    (GROUP_CALL, "    this.dispatchEvent('conferenceRecoveryRequired', reason);\n", 1),
    (GROUP_CALLS, "      createdInstance.addEventListener('conferenceRecoveryRequired', (reason) => {\n"
                  "        void this.recoverConference(createdInstance, reason);\n", 1),
    (GROUP_CALLS, "import pause from '@helpers/schedulers/pause';\n", 1),
    (GROUP_CALLS, "import {toastNew} from '@components/toast';\n", 1),
    (GROUP_CALLS, "import {GroupCallId, GroupCallConnectionType} from '@appManagers/appGroupCallsManager';\n", 1),
    # What the report reads: the bytes of a frame, before the frame takes them, on both sides.
    (E2E_WORKER, "    const encrypted = new Uint8Array(frame.data);\n    let decrypted = await call.decrypt(", 1),
)

# The rejoins an instance asks for (requestConferenceRecovery, requestConferenceRecoveryForForbidden), sorted:
# the ones the encryption asks for, which the controller bounds (isE2eRejoinReason), and Web K's own watchdog of
# its pollers, which is a transport's matter. An upstream reason of its own is one to sort.
_REJOIN_REASON = re.compile(r"\brequestConferenceRecovery(?:ForForbidden)?\('([\w-]+)'")
E2E_REJOIN_REASONS = {"e2e-failure", "membership-lost", "chain-behind", "decrypt-stalled", "roster-forbidden",
                      "member-prune-forbidden", "chain-forbidden", "sync-refresh-forbidden", "broadcast-forbidden",
                      "source-resolution-forbidden"}
TRANSPORT_REJOIN_REASONS = {"sync-unrecoverable-locally"}

# Who reads which kind of call. A call's `.e2e` (its encryption worker; the instance's own `this.e2e` is its
# crypto) outside the worker's port: the emoji badge and the panel's class for it ask it (a chat's call shows
# them), the title asks it together with the chat (a chat's call is named by its chat), the status report's
# connection asks it, the sandbox's stories set it. `isConference` is the interface of a conference, `isE2e`
# the crypto's path. An upstream change to any of these counts is a new reader to sort.
_E2E_READ = re.compile(r"(?<![\w$])(?!this\??\.)[\w$]+\??\.e2e\b")
E2E_READS = {GROUP_CALL_POPUP: 2, "src/components/groupCall/title.ts": 1, GROUP_CALL_CONNECTION: 1,
             "src/components/popupSandbox/stories/calls.ts": 1}
_IS_CONFERENCE_READ = re.compile(r"\.isConference\b")
IS_CONFERENCE_READS = {GROUP_CALLS: 2, GROUP_CALL_CONNECTION: 1, GROUP_CALL_POPUP: 4, GROUP_CALL_PARTICIPANTS: 3,
                       SHARE_INVITE: 1, CALL_SETTINGS: 1, IM_MANAGER: 1}
_IS_E2E_READ = re.compile(r"\.isE2e\b")
IS_E2E_READS = {GROUP_CALLS: 3, GROUP_CALL: 1}
# The join-as list is asked by nothing; its maker stays for the manager's own sake.
_JOIN_AS_LIST = re.compile(r"\bgetGroupCallJoinAs\(")
JOIN_AS_LISTS = {"src/lib/appManagers/appGroupCallsManager.ts": 1}
# The RTMP player: made by openRtmpCallViewer only, which nothing calls, and the stream joined by that player
# only.
_RTMP_PLAYER = re.compile(r"\bopenRtmpCallViewer\(|\bnew AppMediaViewerRtmp\(|\brtmpCallsController\.joinCall\(")
RTMP_PLAYERS = {"src/lib/calls/openRtmpCallViewer.ts": 2, "src/components/mediaViewer/rtmp.ts": 1}
# Starting a stream: the chat's menu item, which IS_LIVE_STREAM_SUPPORTED hides, the player nothing opens, the
# sandbox's story, and the popup itself.
_RTMP_START = re.compile(r"\bshowRtmpStartStreamPopup\(")
RTMP_STARTS = {"src/components/chat/topbar.ts": 1, "src/components/mediaViewer/rtmp.ts": 1,
               "src/components/popupSandbox/stories/misc.ts": 1, "src/components/rtmp/adminPopup.tsx": 1}
# Starting or stopping a recording: the recording popup (made by showRtmpRecordPopup, which nothing calls) and its
# request; the manager's own methods are no calls.
_RECORDING = re.compile(r"\bshowRtmpRecordPopup\(|\.startRecording\(|\.stopRecording\(")
RECORDINGS = {"src/components/rtmp/recordPopup.tsx": 2}
# The recording entries' strings are in the strings alone.
_RECORDING_ENTRY = re.compile(r"""['"`]Rtmp\.MediaViewer\.Menu\.(?:Start|Stop)Recording['"`]""")
RECORDING_ENTRIES = {"src/lang.ts": 2}


def e2e_group_calls(tree):
    for rel, text, count in E2E_GROUP_CALL_RELIES_ON:
        tree.expect(rel, text, count)
    for rel, old, new in E2E_GROUP_CALL_EDITS:
        tree.replace(rel, old, new)


def verify_e2e_group_calls(sources):
    for rel, old, new in E2E_GROUP_CALL_EDITS:
        text = sources[rel]
        if (new and text.count(new) != 1) or old in (text.replace(new, "") if new else text):
            raise PatchError(f"{rel}: the edit of task 094 is not there")
    if "joinGroupCallInternal(" in _COMMENT.sub("", sources[GROUP_CALLS]).replace("private async joinGroupCallInternal(", ""):
        raise PatchError(f"{GROUP_CALLS}: a group call is joined without end-to-end encryption")
    reasons = set(_REJOIN_REASON.findall(_COMMENT.sub("", sources[GROUP_CALL])))
    if reasons != E2E_REJOIN_REASONS | TRANSPORT_REJOIN_REASONS:
        raise PatchError(f"{GROUP_CALL}: rejoins for {sorted(reasons ^ (E2E_REJOIN_REASONS | TRANSPORT_REJOIN_REASONS))}"
                         ", which the self-healing has not sorted")
    for reason in sorted(reasons):
        counted = reason in ("e2e-failure", "membership-lost", "chain-behind", "decrypt-stalled") or \
            reason.endswith("-forbidden")
        if counted != (reason in E2E_REJOIN_REASONS):
            raise PatchError(f"{GROUP_CALLS}: isE2eRejoinReason sorts the rejoin for {reason!r} wrongly")
    for pattern, expected, what in (
        (_E2E_READ, E2E_READS, "reads of a call's e2e worker"),
        (_IS_CONFERENCE_READ, IS_CONFERENCE_READS, "reads of isConference"),
        (_IS_E2E_READ, IS_E2E_READS, "reads of isE2e"),
        (_JOIN_AS_LIST, JOIN_AS_LISTS, "asks for the join-as list"),
        (_RTMP_PLAYER, RTMP_PLAYERS, "ways into the RTMP player"),
        (_RTMP_START, RTMP_STARTS, "ways to start an RTMP stream"),
        (_RECORDING, RECORDINGS, "ways to record a call"),
        (_RECORDING_ENTRY, RECORDING_ENTRIES, "recording entries"),
    ):
        for rel, text in sources.items():
            if pattern is _E2E_READ and rel.startswith("src/lib/calls/e2e/"):
                continue
            found = len(pattern.findall(_COMMENT.sub("", text)))
            if found != expected.get(rel, 0):
                raise PatchError(f"{rel}: {found} {what}, expected {expected.get(rel, 0)}; is every group call "
                                 "still end-to-end, joined as the account, with no RTMP stream and no recording?")


# --- the colours of calls ---------------------------------------------------------
#
# The owner's decision of 2026-11-12 (variant A, "Шалфей"): calls are drawn in the sage palette of the rebranding
# (task 017 of the server), not in Telegram's colours. Telegram iOS draws a call's background as three
# four-point gradients (CallBackgroundLayer.swift:108-124 at the pinned iOS), which Web K's call screen copies
# (components/call/index.tsx GRADIENT_COLORS): connecting 568FD6 626ED5 A667D5 7664DA, connected ACBD65 459F8D
# 53A4D1 3E917A, weak signal C0508D F09536 CE5081 FC7C4C. Pluma's, the points in the same order:
CALL_BACKGROUNDS = {
    "connecting": ("3a4a3c", "4f6e52", "2c3a2d", "5b7a5e"),
    "active": ("5b7a5e", "6f8f72", "4f6e52", "7fa082"),
    "weak": ("8a5a44", "a86b4c", "7a4e3b", "b97a55"),
}
# The other colours of calls are mapped by meaning onto those sets: Telegram's blue and purple (muted, waiting,
# a raised hand, connecting) onto the connecting one, green (speaking, unmuted) onto the connected one, red and
# orange (muted by an admin) onto the weak one, and the text of a state onto the palette's accents on a dark
# ground (#9DBB9F the accent, #7FA082 the soft one). The group call's screen is always dark; the call's plate
# over a chat keeps white text on its gradient. The buttons that end, decline or leave a call stay red and the
# one that answers it green, as in Telegram's other clients (the owner's decision of 2026-11-13; CALL_BUTTONS
# below). Web K defines them in:
#   - components/call/index.tsx: the 1:1 call's backgrounds;
#   - scss/base.scss: the group call's --gc-* colours, which its stylesheets, the participants' and the
#     microphone's lottie colours (groupCall/index.tsx getColorByMutedState), the avatars' waves (avatarBlobs.ts)
#     and the microphone's gradients and waves (microphoneBlobs.ts) all read;
#   - scss/partials/popups/_groupCall.scss and _call.scss: the call's screens, the only places that take the
#     state texts in the sage palette (CALL_TEXT_SCOPES below);
#   - scss/partials/_chatPinned.scss: the call's plate over a chat (.pinned-call), its gradients per state and its
#     microphone button;
#   - components/topbarWeave.ts: the plate's former canvas gradients, unused but kept in step;
#   - components/popupSandbox/stories/calls.ts: the fake camera of the development sandbox's call stories.
CALL_COLORS = "src/components/call/index.tsx"
CALL_POPUP = "src/scss/partials/popups/_call.scss"
CALL_PLATE = "src/scss/partials/_chatPinned.scss"
CALL_WEAVE = "src/components/topbarWeave.ts"
CALL_SANDBOX = "src/components/popupSandbox/stories/calls.ts"
_SAGE = "(task 017 of the server)"
# The dark theme's colours, which the call's screens take (call/index.tsx and groupCall/index.tsx give them the
# class night).
_NIGHT = {key: new for key, _, new in THEME_COLORS["night"]}
# The group call's state texts (--gc-green/blue/red-text-color) are also read outside calls: by polls, a right
# and a wrong answer (chat/bubbleParts/pollMessageContent/styles.module.scss 280-349), and by the markup's diff
# (scss/partials/_markup.scss 110, 115). The root keeps Telegram's (base.scss 300-302); the sage ones are
# --gc-call-*-text-color, which the screens of the group call (.popup-group-call, groupCall/index.tsx 845) and
# of a 1:1 call (.popup-call, call/index.tsx 829) take as their --gc-*-text-color.
CALL_TEXT_OUTSIDE = ("  --gc-green-text-color: #5CC85E;\n"
                     "  --gc-blue-text-color: #3390ec;\n"
                     "  --gc-red-text-color: #ff595a;\n")
_CALL_TEXT_SCOPE = ("  // pluma: the call's state texts are the sage ones (base.scss --gc-call-*) inside its screen only;\n"
                    "  // polls and the markup's diff read the root's, which keep Telegram's\n"
                    "  --gc-green-text-color: var(--gc-call-green-text-color);\n"
                    "  --gc-blue-text-color: var(--gc-call-blue-text-color);\n"
                    "  --gc-red-text-color: var(--gc-call-red-text-color);\n")
CALL_TEXT_SCOPES = tuple((rel, head + "\n" + tail, head + "\n" + _CALL_TEXT_SCOPE + "\n" + tail)
                         for rel, head, tail in (
    ("src/scss/partials/popups/_groupCall.scss", '.popup-group-call {\n  $parent: ".popup";\n',
     "  // A panel, not a sheet:"),
    (CALL_POPUP, '.popup-call {\n  $parent: ".popup";\n', "  #{$parent} {\n"),
))
_CALL_TEXT_SET = re.compile(r"--gc-(?:green|blue|red)-text-color\s*:")

CALL_COLOR_EDITS = (
    (CALL_COLORS,
     "const GRADIENT_COLORS = {\n"
     "  connecting: '568fd6,626ed5,a667d5,7664da',\n"
     "  active:     'acbd65,459f8d,53a4d1,3e917a',\n"
     "  weak:       'c0508d,f09536,ce5081,fc7c4c'\n"
     "};\n",
     "// pluma: the same gradients in the sage palette, the points in the same order (task 017 of the server; the\n"
     "// owner's decision of 2026-11-12).\n"
     "const GRADIENT_COLORS = {\n"
     + "".join(f"  {state}:{' ' * (11 - len(state))}'{','.join(colors)}'{',' if state != 'weak' else ''}\n"
               for state, colors in CALL_BACKGROUNDS.items())
     + "};\n"),
    ("src/scss/base.scss",
     "  --gc-button-leave-color: rgba(100, 50, 50, .92);\n"
     "  --gc-button-unmuted-color: rgba(27, 66, 42, .92);\n"
     "  --gc-button-muted-color: rgba(38, 53, 76, .92);\n"
     "  --gc-button-hand-color: rgba(71, 40, 63, .92);\n"
     "  --gc-button-unmuted-fill-color: #195530;\n"
     "  --gc-button-muted-fill-color: #3C87F7;\n"
     "  --gc-green-color: #195530;\n"
     "  --gc-blue-color: #3C87F7;\n"
     "  --gc-red-color: #643333;\n"
     "\n"
     "  --gc-primary-text-color: #fff;\n"
     "  --gc-secondary-text-color: #aaaaaa;\n"
     "  --gc-green-text-color: #5CC85E;\n"
     "  --gc-blue-text-color: #3390ec;\n"
     "  --gc-red-text-color: #ff595a;\n",
     f"  // pluma: the call's colours in the sage palette {_SAGE}: red the\n"
     "  // weak signal's, unmuted and green the connected call's, muted, a raised hand and blue the connecting\n"
     "  // call's; Leave keeps Telegram's red\n"
     "  --gc-button-leave-color: rgba(100, 50, 50, .92);\n"
     "  --gc-button-unmuted-color: rgba(79, 110, 82, .92);\n"
     "  --gc-button-muted-color: rgba(44, 58, 45, .92);\n"
     "  --gc-button-hand-color: rgba(58, 74, 60, .92);\n"
     "  --gc-button-unmuted-fill-color: #4F6E52;\n"
     "  --gc-button-muted-fill-color: #5B7A5E;\n"
     "  --gc-green-color: #4F6E52;\n"
     "  --gc-blue-color: #5B7A5E;\n"
     "  --gc-red-color: #7A4E3B;\n"
     "\n"
     "  --gc-primary-text-color: #fff;\n"
     "  // pluma: the dark theme's secondary text (THEME_COLORS)\n"
     f"  --gc-secondary-text-color: {_NIGHT['secondary-text-color'].upper()};\n"
     "  // pluma: polls and the markup's diff read these too, so they keep Telegram's; the call's screens take\n"
     "  // the sage ones below instead (CALL_TEXT_SCOPES)\n"
     + CALL_TEXT_OUTSIDE +
     "  // pluma: the call's state texts in the sage palette: speaking the accent, waiting the soft accent of the\n"
     "  // dark theme, muted by an admin the weak signal's\n"
     "  --gc-call-green-text-color: #9DBB9F;\n"
     "  --gc-call-blue-text-color: #7FA082;\n"
     "  --gc-call-red-text-color: #B97A55;\n"),
    *CALL_TEXT_SCOPES,
    # The group call's panel and its tiles are Telegram's dark greys: the panel the night theme's background, which
    # the participants' section, the theme's surface, stands out of (base.scss 282-285). Pluma's dark theme has its
    # own (THEME_COLORS): its surface is darker than Telegram's background, so on Telegram's panel the section sank
    # into it. A tile without video (_groupCall.scss 261) takes the dark theme's message background.
    ("src/scss/base.scss",
     "  // a popup's background (--background-color at night): the participants' section stands out of it\n"
     "  // as a popup's sections do\n"
     "  --gc-background-color: #181818;\n",
     "  // a popup's background (--background-color at night): the participants' section stands out of it\n"
     "  // as a popup's sections do (pluma: the dark theme's, THEME_COLORS)\n"
     f"  --gc-background-color: {_NIGHT['background-color'].upper()};\n"),
    ("src/scss/base.scss",
     "  --gc-tile-background: #2c2c2e;\n",
     "  // pluma: the dark theme's message background (THEME_COLORS)\n"
     f"  --gc-tile-background: {_NIGHT['message-background-color'].upper()};\n"),
    # The participants' and the microphone's lottie colours read the root's custom properties
    # (helpers/dom/customProperties.ts reads getComputedStyle(document.documentElement)), not the call's screen.
    (GROUP_CALL_POPUP,
     "  const propertyValue = customProperties.getProperty('gc-' + colorStr + '-text-color');\n",
     "  // pluma: the state colours of the call are the sage ones (base.scss --gc-call-*); the root's\n"
     "  // --gc-*-text-color keep Telegram's for polls and the markup's diff\n"
     "  const prefix = colorStr === 'secondary' ? 'gc-' : 'gc-call-';\n"
     "  const propertyValue = customProperties.getProperty(prefix + colorStr + '-text-color');\n"),
    ("src/scss/base.scss",
     "  --gc-microphone-unmuted-from: #00A3B4;\n"
     "  --gc-microphone-unmuted-to: #00CB47;\n"
     "  --gc-microphone-muted-from: #4EABF8;\n"
     "  --gc-microphone-muted-to: #3478F6;\n"
     "  --gc-microphone-hand-from: #DF44B8;\n"
     "  --gc-microphone-hand-to: #3851EB;\n",
     "  // pluma: unmuted the connected call's sage, muted and a raised hand the connecting call's (task 017 of the\n"
     "  // server)\n"
     "  --gc-microphone-unmuted-from: #5B7A5E;\n"
     "  --gc-microphone-unmuted-to: #7FA082;\n"
     "  --gc-microphone-muted-from: #4F6E52;\n"
     "  --gc-microphone-muted-to: #3A4A3C;\n"
     "  --gc-microphone-hand-from: #5B7A5E;\n"
     "  --gc-microphone-hand-to: #2C3A2D;\n"),
    (CALL_PLATE,
     "  initial-value: #0976E3;\n}\n\n@property --pc-c2 {\n  syntax: '<color>';\n  inherits: false;\n"
     "  initial-value: #2BCEFF;\n}\n\n@property --pc-c3 {\n  syntax: '<color>';\n  inherits: false;\n"
     "  initial-value: #2BCEFF;\n}\n",
     "  initial-value: #2C3A2D; // pluma: the muted plate's sage\n}\n\n@property --pc-c2 {\n  syntax: '<color>';\n"
     "  inherits: false;\n  initial-value: #4F6E52;\n}\n\n@property --pc-c3 {\n  syntax: '<color>';\n  inherits: false;\n"
     "  initial-value: #4F6E52;\n}\n"),
    (CALL_PLATE,
     "      // Default (no state class yet) — blue, same as `.is-muted`.\n"
     "      --pc-c1: #0976E3;\n      --pc-c2: #2BCEFF;\n      --pc-c3: #2BCEFF;\n",
     "      // Default (no state class yet) — same as `.is-muted`.\n"
     "      --pc-c1: #2C3A2D;\n      --pc-c2: #4F6E52;\n      --pc-c3: #4F6E52;\n"),
    (CALL_PLATE,
     "  &.is-unmuted .topbar-call-center {\n    --pc-c1: #52CE5D;\n    --pc-c2: #00B1C0;\n    --pc-c3: #00B1C0;\n  }\n"
     "\n"
     "  &.is-muted .topbar-call-center {\n    --pc-c1: #0976E3;\n    --pc-c2: #2BCEFF;\n    --pc-c3: #2BCEFF;\n  }\n"
     "\n"
     "  &.is-muted-by-admin .topbar-call-center {\n    --pc-c1: #F05459;\n    --pc-c2: #766EE9;\n    --pc-c3: #57A4FE;\n"
     "  }\n"
     "\n"
     "  &.is-rtmp .topbar-call-center {\n    --pc-c1: #4588E3;\n    --pc-c2: #976FFF;\n    --pc-c3: #E46ACE;\n  }\n"
     "\n"
     "  &.is-connecting .topbar-call-center {\n    --pc-c1: #8599aa;\n    --pc-c2: #8599aa;\n    --pc-c3: #8599aa;\n"
     "  }\n"
     "\n"
     "  // Mic button color: green when actively unmuted, primary otherwise.\n"
     "  &.is-unmuted .topbar-call-mic-btn {\n    background-color: #54B655;\n\n    @include hover() {\n"
     "      background-color: #4D9F4C !important;\n    }\n  }\n",
     f"  // pluma: the plate's states in the sage palette {_SAGE}: unmuted the\n"
     "  // connected call's, muted, a stream and connecting the connecting call's, muted by an admin the weak signal's\n"
     "  &.is-unmuted .topbar-call-center {\n    --pc-c1: #5B7A5E;\n    --pc-c2: #6F8F72;\n    --pc-c3: #6F8F72;\n  }\n"
     "\n"
     "  &.is-muted .topbar-call-center {\n    --pc-c1: #2C3A2D;\n    --pc-c2: #4F6E52;\n    --pc-c3: #4F6E52;\n  }\n"
     "\n"
     "  &.is-muted-by-admin .topbar-call-center {\n    --pc-c1: #8A5A44;\n    --pc-c2: #A86B4C;\n    --pc-c3: #7A4E3B;\n"
     "  }\n"
     "\n"
     "  &.is-rtmp .topbar-call-center {\n    --pc-c1: #3A4A3C;\n    --pc-c2: #5B7A5E;\n    --pc-c3: #4F6E52;\n  }\n"
     "\n"
     "  &.is-connecting .topbar-call-center {\n    --pc-c1: #3A4A3C;\n    --pc-c2: #3A4A3C;\n    --pc-c3: #3A4A3C;\n"
     "  }\n"
     "\n"
     "  // Mic button color: the connected call's sage when actively unmuted, primary otherwise.\n"
     "  &.is-unmuted .topbar-call-mic-btn {\n    background-color: #6F8F72;\n\n    @include hover() {\n"
     "      background-color: #5B7A5E !important;\n    }\n  }\n"),
    (CALL_WEAVE,
     "    const MUTED_BY_ADMIN_STOPS: ColorStops = [[0, '#F05459'], [.4, '#766EE9'], [1, '#57A4FE']];\n"
     "    const UNMUTED_STOPS: ColorStops = [[0, '#52CE5D'], [1, '#00B1C0']];\n"
     "    const MUTED_STOPS: ColorStops = [[0, '#0976E3'], [1, '#2BCEFF']];\n"
     "    const CONNECTING_STOPS: ColorStops = [[0, '#8599aa'], [1, '#8599aa']];\n"
     "    const RTMP_STOPS: ColorStops = [[0, '#4588E3'], [.5, '#976FFF'], [1, '#E46ACE']];\n",
     f"    // pluma: the plate's colours in the sage palette {_SAGE}, as\n"
     "    // .pinned-call has them\n"
     "    const MUTED_BY_ADMIN_STOPS: ColorStops = [[0, '#8A5A44'], [.4, '#A86B4C'], [1, '#7A4E3B']];\n"
     "    const UNMUTED_STOPS: ColorStops = [[0, '#5B7A5E'], [1, '#6F8F72']];\n"
     "    const MUTED_STOPS: ColorStops = [[0, '#2C3A2D'], [1, '#4F6E52']];\n"
     "    const CONNECTING_STOPS: ColorStops = [[0, '#3A4A3C'], [1, '#3A4A3C']];\n"
     "    const RTMP_STOPS: ColorStops = [[0, '#3A4A3C'], [.5, '#5B7A5E'], [1, '#4F6E52']];\n"),
    # Accept of a 1:1 call (call/index.tsx 569-573, CallButton color="green"; _call.scss 348-350) read the
    # group call's speaking green, which is sage now; it keeps Telegram's. Decline and End take the theme's
    # danger colour (_call.scss 344-346) and stay as they are.
    (CALL_POPUP,
     "    &-green {\n"
     "      background-color: var(--gc-green-text-color) !important;\n"
     "    }\n",
     "    // pluma: Accept keeps Telegram's green; --gc-green-text-color, speaking, is the palette's\n"
     "    &-green {\n"
     "      background-color: #5CC85E !important;\n"
     "    }\n"),
    (CALL_SANDBOX,
     "    gradient.addColorStop(0, '#3e917a');\n"
     "    gradient.addColorStop(0.5, '#53a4d1');\n"
     "    gradient.addColorStop(1, '#a667d5');\n",
     f"    // pluma: the call's colours in the sage palette {_SAGE}\n"
     "    gradient.addColorStop(0, '#4f6e52');\n"
     "    gradient.addColorStop(0.5, '#7fa082');\n"
     "    gradient.addColorStop(1, '#3a4a3c');\n"),
)

# Telegram's colours of calls, as the places above had them. Most are found nowhere else in the client and must
# be gone from every source; a few are also colours of something else (the accent, the danger and green of a
# theme, Premium's gradient, a sticker's outline, the greys of Telegram's dark theme) and must be gone from the
# call's own files, from the --gc-* colours and from the call's plate.
TELEGRAM_CALL_COLORS = (
    "568fd6", "626ed5", "a667d5", "7664da", "acbd65", "459f8d", "53a4d1", "3e917a", "c0508d", "f09536", "ce5081",
    "fc7c4c", "195530", "3c87f7", "643333", "00a3b4", "00cb47", "4eabf8", "3478f6", "df44b8", "3851eb", "0976e3",
    "2bceff", "52ce5d", "00b1c0", "f05459", "766ee9", "57a4fe", "8599aa", "54b655", "4d9f4c",
)
TELEGRAM_CALL_COLORS_SHARED = ("5cc85e", "3390ec", "ff595a", "4588e3", "976fff", "e46ace", "181818", "aaaaaa",
                               "2c2c2e")
TELEGRAM_CALL_TINTS = ("100, 50, 50", "27, 66, 42", "38, 53, 76", "71, 40, 63")
# The buttons that keep Telegram's colours, each exactly as the edits above leave it and only there: Leave of a
# group call (groupCall/index.tsx 664-668 makes it .group-call-button-red, _groupCall.scss 139-141 paints it
# with --gc-button-leave-color) and Accept of a 1:1 call.
CALL_BUTTONS = (
    ("src/scss/base.scss", "  --gc-button-leave-color: rgba(100, 50, 50, .92);\n"),
    (CALL_POPUP, "    &-green {\n      background-color: #5CC85E !important;\n    }\n"),
)
_TELEGRAM_CALL_COLOR = re.compile(r"(?<![0-9A-Fa-f])(?:" + "|".join(TELEGRAM_CALL_COLORS) + r")(?![0-9A-Fa-f])"
                                  r"|rgba?\((?:" + "|".join(TELEGRAM_CALL_TINTS) + r"),", re.IGNORECASE)
_TELEGRAM_CALL_COLOR_SHARED = re.compile(r"(?<![0-9A-Fa-f])(?:" + "|".join(TELEGRAM_CALL_COLORS_SHARED) +
                                         r")(?![0-9A-Fa-f])", re.IGNORECASE)
# The call's own files: the screens of 1:1 and group calls, conferences, the plate and its parts.
_CALL_UI = re.compile(r"^src/(?:components/(?:call|groupCall|conferenceCall)/|components/(?:topbarCall\.tsx|"
                      r"topbarWeave\.ts|groupCallActiveIcon\.ts)$|components/popupSandbox/stories/calls\.ts$|"
                      r"scss/partials/popups/_(?:call|groupCall|conferenceCall)\.scss$|scss/partials/_chatPinned\.scss$)")


def call_colors(tree):
    for rel, old, new in CALL_COLOR_EDITS:
        tree.replace(rel, old, new)


def verify_call_colors(sources):
    for rel, button in CALL_BUTTONS:
        if sources[rel].count(button) != 1:
            raise PatchError(f"{rel}: a call's button does not keep Telegram's colour")
    if sources["src/scss/base.scss"].count(CALL_TEXT_OUTSIDE) != 1:
        raise PatchError("src/scss/base.scss: the root's --gc-*-text-color, which polls and the markup read, do not "
                         "keep Telegram's colours")
    for rel, old, new in CALL_COLOR_EDITS:
        if sources[rel].count(new) != 1 or old in sources[rel]:
            raise PatchError(f"{rel}: the call is not in the sage palette")
    for rel, text in sources.items():
        for r, kept in CALL_BUTTONS + (("src/scss/base.scss", CALL_TEXT_OUTSIDE),):
            if r == rel:
                text = text.replace(kept, "")
        for r, _, scope in CALL_TEXT_SCOPES:
            if r == rel:
                text = text.replace(scope, "")
        if _CALL_TEXT_SET.search(text) or ("gc-call-" in text and not _CALL_UI.match(rel)
                                           and rel != "src/scss/base.scss"):
            raise PatchError(f"{rel}: the call's state texts are set or read outside a call's screen; polls and "
                             "the markup keep Telegram's colours")
        m = _TELEGRAM_CALL_COLOR.search(text)
        if not m and _CALL_UI.match(rel):
            m = _TELEGRAM_CALL_COLOR_SHARED.search(text)
        if not m and rel == "src/scss/base.scss":
            m = _TELEGRAM_CALL_COLOR_SHARED.search("".join(re.findall(r"^\s*--gc-[^\n]*\n", text, re.MULTILINE)))
        if m:
            raise PatchError(f"{rel}: Telegram's call colour {m.group()!r} is still there; a call is drawn in the "
                             "sage palette")


# --- the screens of the login code ----------------------------------------------
#
# Task 076 (ADR 0044): the server sends the code to the person's other Pluma
# session (auth.sentCodeTypeApp) or to their own Telegram, in a message from
# Pluma's account there (auth.sentCodeTypeFragmentSms, its url the chat with
# that account); a code that did not reach Telegram comes as
# auth.sentCodeTypeSms, and the administrator issues it. Pluma sends no SMS: a
# next_type of SMS is "Didn't get the code?" (App, FragmentSms) and "Send
# again" after a countdown (Sms), both auth.resendCode on the same card, which
# applies the new sentCode in place (AuthCodeCard.tsx applyNewSentCode). The
# Fragment and SMS screens get Pluma's texts and the card's filled button
# (wordSubmit) under the code: "Open Telegram" opens the chat, "Open Telegram
# settings" the privacy setting that lets the account find the person by their
# number (tg://settings/phone_privacy: Android LaunchActivity.java:2654, iOS
# OpenUrl.swift:1025, tdesktop deep_links/deep_links_settings.cpp). A browser
# cannot tell whether an app takes tg://, so the buttons always show (the first
# one only with a chat to open). Fragment's sticker (jolly_roger) gives way to
# the tracking monkey of the other codes; the screen of a code that did not
# reach Telegram has Utya searching (UtyanSearch). With no next_type the row
# is hidden, as upstream has it (updateResend).
#
# auth.resendCode can also fail in ways upstream's card takes for "An error
# occurred" with the link offered again at once. PHONE_CODE_EXPIRED goes back
# to the number, as the pencil does; SEND_CODE_UNAVAILABLE (no further try
# through Telegram) is the administrator's code: an alert says so and the row
# goes, as with no next_type; a flood wait is the card's own "Too many
# attempts" line, and the countdown runs to its end before the link is back.
# A resend answer that comes after the card has gone is dropped, as its error
# already was: applied, it would store the code card's state again and start
# a countdown nothing stops.

AUTH_CODE = "src/pages/cards/AuthCodeCard.tsx"
SENT_CODE = "src/pages/sentCode.ts"
LANG_SIGN = "src/langSign.ts"

# The English strings, as langSign.ts has them; other languages come from the
# server's language pack. "Telegram" in them is the real Telegram: they are
# added after the rename (rebrand), and verify knows them.
LOGIN_CODE_STRINGS = (
    ("Pluma.Code.SentTelegram",
     "**Check Telegram**\\nWe\\'ve sent the code for **%s** to your Telegram, in a message from the Pluma account."),
    ("Pluma.Code.OpenTelegram", "Open Telegram"),
    ("Pluma.Code.NotReceived", "[Didn\\'t get the code?]()"),
    ("Pluma.Code.NotDelivered",
     "**Code didn\\'t reach Telegram**\\nThe code for **%s** didn\\'t reach your Telegram. Let Telegram find you by "
     "your number: **Settings → Privacy and Security → Phone Number → Who can find me by my number? → Everybody**."
     "\\n\\nNo Telegram? Ask the administrator for the code and enter it here."),
    ("Pluma.Code.OpenTelegramSettings", "Open Telegram settings"),
    ("Pluma.Code.SendAgainIn", "Send again in %s"),
    ("Pluma.Code.SendAgain", "[Send again]()"),
    ("Pluma.Code.Sending", "Sending…"),
    ("Pluma.Code.AskAdministrator", "Ask the administrator"),
    ("Pluma.Code.AskAdministratorText", "Ask the Pluma administrator for your code and enter it here."),
)
LOGIN_CODE_STRING_LINES = tuple(f"  '{key}': '{value}'," for key, value in LOGIN_CODE_STRINGS)

# The links of the real Telegram app that the card gives to the system: the
# only tg: links of the client (verify), each once.
TELEGRAM_APP_LINKS = (
    (AUTH_CODE, "/^tg:\\/\\/resolve\\?domain=\\w+$/"),
    (AUTH_CODE, "'tg://settings/phone_privacy'"),
)

_RESENDING = "  'Login.Code.Resending': 'Requesting a new code...',\n"

LOGIN_CODE_EDITS = (
    (LANG_SIGN, _RESENDING, _RESENDING + "".join(line + "\n" for line in LOGIN_CODE_STRING_LINES)),
    (SENT_CODE,
     "  if(sentCode.next_type?._ === 'auth.codeTypeFragmentSms') return 0;\n"
     "  return sentCode.timeout || 0;\n"
     "}\n",
     "  if(sentCode.next_type?._ === 'auth.codeTypeFragmentSms') return 0;\n"
     "  return sentCode.timeout || 0;\n"
     "}\n"
     "\n"
     "/**\n"
     " * pluma: the resend row of the screens of a code sent through Telegram. Pluma sends no SMS: from a\n"
     " * code in the app or in Telegram a next type of SMS is \"Didn't get the code?\", which leads to the\n"
     " * screen of a code that did not reach Telegram (`auth.sentCodeTypeSms`), and there it is \"Send\n"
     " * again\", another try through Telegram. Undefined where upstream's labels stay.\n"
     " */\n"
     "export function getPlumaResendLangKeys(sentCode: SentCode): PlumaResendLangKeys | undefined {\n"
     "  if(sentCode.next_type?._ !== 'auth.codeTypeSms') return undefined;\n"
     "  switch(sentCode.type._) {\n"
     "    case 'auth.sentCodeTypeApp':\n"
     "    case 'auth.sentCodeTypeFragmentSms':\n"
     "      return {link: 'Pluma.Code.NotReceived', pending: 'Pluma.Code.SendAgainIn', sending: 'Pluma.Code.Sending'};\n"
     "    case 'auth.sentCodeTypeSms':\n"
     "      return {link: 'Pluma.Code.SendAgain', pending: 'Pluma.Code.SendAgainIn', sending: 'Pluma.Code.Sending'};\n"
     "    default:\n"
     "      return undefined;\n"
     "  }\n"
     "}\n"
     "\n"
     "/** pluma: the link once the countdown is over, the countdown, and the line while the request runs. */\n"
     "export type PlumaResendLangKeys = {link: LangPackKey, pending: LangPackKey, sending: LangPackKey};\n"),
    ("src/global.d.ts",
     "    | 'PHONE_CODE_INVALID'\n    | 'WIDGET_RESPONSE_TIMEOUT'\n",
     "    | 'PHONE_CODE_INVALID'\n"
     "    // pluma: auth.resendCode when no other way to send the code is left\n"
     "    | 'SEND_CODE_UNAVAILABLE'\n"
     "    | 'WIDGET_RESPONSE_TIMEOUT'\n"),
    (AUTH_CODE, "import simpleConfirmation from '@components/popups/simpleConfirmation';\n",
     "import simpleConfirmation, {showSimpleConfirmationPopup} from '@components/popups/simpleConfirmation';\n"),
    (AUTH_CODE, "  getCodeLength,\n  getResendLangKey,\n",
     "  getCodeLength,\n  getPlumaResendLangKeys,\n  getResendLangKey,\n"),
    (AUTH_CODE, "type Spec = Extract<CardSpec, {name: 'authCode'}>;\n",
     "type Spec = Extract<CardSpec, {name: 'authCode'}>;\n"
     "\n"
     "// pluma: links of the real Telegram app, not Pluma's (plm://), that the screens of a code sent\n"
     "// through Telegram give to the system: the chat with the account that wrote the code\n"
     "// (`auth.sentCodeTypeFragmentSms.url`), and the privacy setting that lets the account find the person\n"
     "// by their number (Android LaunchActivity, iOS OpenUrl, tdesktop deep_links_settings)\n"
     f"const TELEGRAM_CHAT_LINK = {TELEGRAM_APP_LINKS[0][1]};\n"
     f"const TELEGRAM_PHONE_PRIVACY_LINK = {TELEGRAM_APP_LINKS[1][1]};\n"
     "\n"
     "/**\n"
     " * pluma: gives a link of the real Telegram app to the system, as tweb gives it a tg:// link it cannot\n"
     " * open itself (confirmOpenUrl). A browser cannot tell whether an app takes the scheme, so the buttons\n"
     " * are always there, and the text says where to go without them.\n"
     " */\n"
     "function openTelegramLink(url: string) {\n"
     "  const a = document.createElement('a');\n"
     "  a.href = url;\n"
     "  a.click();\n"
     "}\n"),
    (AUTH_CODE, "  const [errorContent, setErrorContent] = createSignal<JSX.Element>();\n",
     "  const [errorContent, setErrorContent] = createSignal<JSX.Element>();\n"
     "  // pluma: the filled button of the screens of a code sent through Telegram\n"
     "  const [telegramButton, setTelegramButton] = createSignal<{url: string, text: LangPackKey}>();\n"),
    (AUTH_CODE,
     "    if(sentCode.type._ === 'auth.sentCodeTypeFragmentSms') {\n",
     "    // pluma: Utya searching on the screen of a code that did not reach Telegram; a code in\n"
     "    // Telegram (Fragment's type) has the monkey of the other codes, not Fragment's sticker\n"
     "    if(sentCode.type._ === 'auth.sentCodeTypeSms') {\n"),
    (AUTH_CODE, "      }, 'jolly_roger').then((animation) => {\n", "      }, 'UtyanSearch').then((animation) => {\n"),
    (AUTH_CODE,
     "    const key = getResendLangKey(sentCode.next_type);\n",
     "    // pluma: the labels of the screens of a code sent through Telegram\n"
     "    const pluma = getPlumaResendLangKeys(sentCode);\n"
     "    const key = pluma?.link ?? getResendLangKey(sentCode.next_type);\n"),
    (AUTH_CODE,
     "      setResendContent(i18n(getResendPendingLangKey(sentCode.next_type), [toHHMMSS(diff)]));\n",
     "      setResendContent(i18n(pluma?.pending ?? getResendPendingLangKey(sentCode.next_type), [toHHMMSS(diff)]));\n"),
    (AUTH_CODE,
     "  function resendCode() {\n    if(resending) return;\n",
     "  /**\n"
     "   * pluma: the errors of a resend that are not a failure to report. An expired code goes back to the\n"
     "   * number, as the pencil does; with no further try through Telegram the code is the administrator's,\n"
     "   * and the row goes, as with no next type; a flood wait is the card's line for it, and the countdown\n"
     "   * runs to its end before the link is offered again. Returns whether the error was one of them.\n"
     "   */\n"
     "  function handlePlumaResendError(err: ApiError) {\n"
     "    if(err.type === 'PHONE_CODE_EXPIRED') {\n"
     "      toastNew({langPackKey: 'PHONE_CODE_EXPIRED'});\n"
     "      navigate({name: 'signIn'});\n"
     "      return true;\n"
     "    }\n"
     "\n"
     "    if(err.type === 'SEND_CODE_UNAVAILABLE') {\n"
     "      sentCode = {...sentCode, next_type: undefined};\n"
     "      persistSentCode();\n"
     "      updateResend();\n"
     "      showSimpleConfirmationPopup({\n"
     "        titleLangKey: 'Pluma.Code.AskAdministrator',\n"
     "        descriptionLangKey: 'Pluma.Code.AskAdministratorText',\n"
     "        buttons: [{langKey: 'OK'}]\n"
     "      });\n"
     "      return true;\n"
     "    }\n"
     "\n"
     "    const floodWait = getFloodWaitTime(err);\n"
     "    if(floodWait.hasWaitTime) {\n"
     "      sentCode.resend_deadline = tsNow(true) + floodWait.waitTime;\n"
     "      persistSentCode();\n"
     "      setErrorContent(i18n('Login.Code.TooManyAttempts', [wrapFormattedDuration(formatDuration(floodWait.waitTime))]));\n"
     "      updateResend();\n"
     "      return true;\n"
     "    }\n"
     "\n"
     "    return false;\n"
     "  }\n"
     "\n"
     "  function resendCode() {\n    if(resending) return;\n"),
    (AUTH_CODE,
     "      resending = false;\n\n      return continueLogin(code, {\n",
     "      resending = false;\n"
     "      // pluma: an answer that comes after the card has gone is dropped, as its error is: applied, it\n"
     "      // would store the code card's state again and start a countdown that nothing stops\n"
     "      if(isGone()) {\n"
     "        return;\n"
     "      }\n"
     "\n"
     "      return continueLogin(code, {\n"),
    (AUTH_CODE,
     "      console.error('auth.resendCode error:', err);\n",
     "      if(handlePlumaResendError(err)) {\n"
     "        return;\n"
     "      }\n"
     "\n"
     "      console.error('auth.resendCode error:', err);\n"),
    (AUTH_CODE,
     "    setResendContent(i18n('Login.Code.Resending'));\n",
     "    setResendContent(i18n(getPlumaResendLangKeys(sentCode)?.sending ?? 'Login.Code.Resending')); // pluma\n"),
    (AUTH_CODE, "    let args: any[] | undefined;\n",
     "    let args: any[] | undefined;\n"
     "    let button: {url: string, text: LangPackKey} | undefined; // pluma\n"),
    (AUTH_CODE,
     "      case 'auth.sentCodeTypeSms':\n"
     "      // the web client cannot attest with Play Integrity / SafetyNet, so a\n",
     "      // pluma: Pluma sends no SMS: a code that did not reach the person's Telegram, which the\n"
     "      // administrator issues, and the way to let Telegram find them by their number\n"
     "      case 'auth.sentCodeTypeSms':\n"
     "        key = 'Pluma.Code.NotDelivered';\n"
     "        args = [wrapLeftToRight(sentCode.phone_number)];\n"
     "        button = {url: TELEGRAM_PHONE_PRIVACY_LINK, text: 'Pluma.Code.OpenTelegramSettings'};\n"
     "        break;\n"
     "      // the web client cannot attest with Play Integrity / SafetyNet, so a\n"),
    (AUTH_CODE,
     "      case 'auth.sentCodeTypeFragmentSms': {\n"
     "        key = 'PhoneNumber.Code.Fragment.Info';\n"
     "        const a = document.createElement('a');\n"
     "        setBlankToAnchor(a);\n"
     "        a.href = type.url;\n"
     "        args = [a];\n"
     "        break;\n"
     "      }\n",
     "      // pluma: Pluma has no Fragment numbers: a code sent to the person's Telegram, in a message from\n"
     "      // the account whose chat url opens (none when the server does not know it)\n"
     "      case 'auth.sentCodeTypeFragmentSms':\n"
     "        key = 'Pluma.Code.SentTelegram';\n"
     "        args = [wrapLeftToRight(sentCode.phone_number)];\n"
     "        if(TELEGRAM_CHAT_LINK.test(type.url)) {\n"
     "          button = {url: type.url, text: 'Pluma.Code.OpenTelegram'};\n"
     "        }\n"
     "        break;\n"),
    (AUTH_CODE, "    setSentTypeContent(i18n(key, args));\n",
     "    setSentTypeContent(i18n(key, args));\n"
     "    setTelegramButton(button); // pluma\n"),
    (AUTH_CODE,
     "          text=\"Login.Next\"\n"
     "        />\n"
     "      </Show>\n",
     "          text=\"Login.Next\"\n"
     "        />\n"
     "      </Show>\n"
     "      {/* pluma: the filled button of the screens of a code sent through Telegram */}\n"
     "      <Show when={telegramButton()} keyed>\n"
     "        {(button) => (\n"
     "          <Button\n"
     "            class={classNames('btn-primary btn-color-primary', styles.wordSubmit)}\n"
     "            onClick={() => openTelegramLink(button.url)}\n"
     "            text={button.text}\n"
     "          />\n"
     "        )}\n"
     "      </Show>\n"),
)


def login_code_screens(tree):
    # What the edits rely on: the sticker of the screen of a code that did
    # not reach Telegram, and the one use of setBlankToAnchor (and its
    # import, which goes with it).
    tree.expect("src/lib/lottie/lottieLoader.ts", "  | 'UtyanSearch'\n")
    tree.expect(AUTH_CODE, "setBlankToAnchor", 3)
    for rel, old, new in LOGIN_CODE_EDITS:
        tree.replace(rel, old, new)
    tree.replace(AUTH_CODE, "import setBlankToAnchor from '@lib/richTextProcessor/setBlankToAnchor';\n", "")


def verify_login_code_screens(sources):
    for rel, old, new in LOGIN_CODE_EDITS:
        text = sources[rel]
        if text.count(new) != 1 or old in text.replace(new, ""):
            raise PatchError(f"{rel}: the edit of task 076 is not there")
    for line in LOGIN_CODE_STRING_LINES:
        if sources[LANG_SIGN].split("\n").count(line) != 1:
            raise PatchError(f"{LANG_SIGN}: {line.strip()[:60]!r} is not there once")
    for s in ("'jolly_roger'", "'PhoneNumber.Code.Fragment.Info'", "setBlankToAnchor"):
        if s in sources[AUTH_CODE]:
            raise PatchError(f"{AUTH_CODE}: {s} is still there; a code in Telegram is no Fragment code")


# --- updates of an open tab -----------------------------------------------------
#
# A release of the site reaches a tab that stays open within the hour, and the
# operator can make one mandatory (the owner's decision of 2026-11-13). Upstream
# asks the site's `version` every 30 minutes and shows its Update button when it
# differs from the running one (sidebarLeft/index.ts, CHECK_UPDATE_INTERVAL), but
# every Pluma build of one upstream commit is the same "2.3 (686)": the build is
# this repository's commit instead, in the site as pluma-version, a name without
# an extension the service worker caches (requestCache of serviceWorker/index.service.ts
# takes .js, .json and the like). A build of a higher PLUMA_REQUIRED_EPOCH
# (config/app.env) than the tab's is a mandatory release: the tab goes under the
# screen of a tab that cannot go on (pages/deactivatedScreen.ts, upstream's for a
# newer version in another tab), which reloads it however it is closed.

RELEASE_FILE = "public/pluma-version"
UPDATE_SIDEBAR = "src/components/sidebarLeft/index.ts"
SERVICE_WORKER = "src/lib/serviceWorker/index.service.ts"
# The files of the site the service worker answers from its cache.
SERVICE_WORKER_CACHED = r"/\.(js|css|jpe?g|json|wasm|png|mp3|svg|tgs|ico|woff2?|ttf)(?:\?.*)?$/"
UPDATE_APP = "src/config/app.ts"
UPDATE_STRINGS = (
    ("Pluma.Update.Required.Title", "Update required"),
    ("Pluma.Update.Required.Subtitle", "This version can no longer be used.\\nClick anywhere to reload this tab."),
)
UPDATE_STRING_LINES = tuple(f"  '{key}': '{value}'," for key, value in UPDATE_STRINGS)
UPDATE_CHECK = (
    "    {\n"
    "      const CHECK_UPDATE_INTERVAL = 1800e3;\n"
    "      const checkUpdateInterval = setInterval(() => {\n"
    "        fetch('version', {cache: 'no-cache'})\n"
    "        .then((res) => (res.status === 200 && res.ok && res.text()) || Promise.reject())\n"
    "        .then((text) => {\n"
    "          if(text !== App.versionFull) {\n"
    "            this.hasUpdate = true;\n"
    "            clearInterval(checkUpdateInterval);\n"
    "\n"
    "            if(!this.newBtnMenu.classList.contains('is-hidden')) {\n"
    "              this.updateBtn.classList.remove('is-hidden');\n"
    "            }\n"
    "          }\n"
    "        })\n"
    "        .catch(noop);\n"
    "      }, CHECK_UPDATE_INTERVAL);\n"
    "    }\n",
    "    {\n"
    "      // pluma: a release of the site is a build of Pluma's, while every build of one Web K is the same `version`:\n"
    "      // the page compares its build with the site's pluma-version (no extension, which the service worker would\n"
    "      // cache), every 15 minutes and when it is shown again, a minute at least after the last time, so a release\n"
    "      // reaches an open tab within the hour. Another build shows the Update button; one of a higher required epoch\n"
    "      // (a mandatory release, ci/patch.py) leaves the tab under the screen of an updated version, closed by a reload\n"
    "      const CHECK_UPDATE_INTERVAL = 900e3;\n"
    "      const CHECK_UPDATE_AGAIN_AFTER = 60e3;\n"
    "      let checkedAt = 0;\n"
    "      let updateRequired = false;\n"
    "      const checkUpdate = () => {\n"
    "        if(updateRequired) {\n"
    "          return;\n"
    "        }\n"
    "\n"
    "        checkedAt = Date.now();\n"
    "        fetch('pluma-version', {cache: 'no-cache'})\n"
    "        .then((res) => (res.status === 200 && res.ok && res.json()) || Promise.reject())\n"
    "        .then((deployed: {build?: unknown, epoch?: unknown}) => {\n"
    "          if(updateRequired || typeof(deployed?.build) !== 'string' || deployed.build === App.plumaBuild) {\n"
    "            return;\n"
    "          }\n"
    "\n"
    "          if(typeof(deployed.epoch) === 'number' && deployed.epoch > App.plumaRequiredEpoch) {\n"
    "            updateRequired = true;\n"
    "            clearInterval(checkUpdateInterval);\n"
    "            showDeactivatedScreen({\n"
    "              title: 'Pluma.Update.Required.Title',\n"
    "              subtitle: 'Pluma.Update.Required.Subtitle',\n"
    "              onClick: () => appNavigationController.reload()\n"
    "            });\n"
    "            return;\n"
    "          }\n"
    "\n"
    "          this.hasUpdate = true;\n"
    "          if(!this.newBtnMenu.classList.contains('is-hidden')) {\n"
    "            this.updateBtn.classList.remove('is-hidden');\n"
    "          }\n"
    "        })\n"
    "        .catch(noop);\n"
    "      };\n"
    "      const checkUpdateInterval = setInterval(checkUpdate, CHECK_UPDATE_INTERVAL);\n"
    "      const onShown = () => {\n"
    "        if(document.visibilityState === 'visible' && Date.now() - checkedAt >= CHECK_UPDATE_AGAIN_AFTER) {\n"
    "          checkUpdate();\n"
    "        }\n"
    "      };\n"
    "      document.addEventListener('visibilitychange', onShown);\n"
    "      window.addEventListener('focus', onShown);\n"
    "    }\n",
)
UPDATE_IMPORT = (
    "import App, {getAppVersionText} from '@config/app';\n",
    "import App, {getAppVersionText} from '@config/app';\n"
    "import {showDeactivatedScreen} from '@/pages/deactivatedScreen';\n",
)
UPDATE_LANG_ANCHOR = ("  'Deactivated.LoadFailed.Subtitle': 'Part of the app could not be downloaded. Check your connection."
                      "\\nClick anywhere to reload this tab.',\n")


def update_app_edit(c):
    return ("  build: +import.meta.env.VITE_BUILD,\n",
            "  build: +import.meta.env.VITE_BUILD,\n"
            "  // pluma: the release of the site this page is (ci/patch.py, update_prompts)\n"
            f"  plumaBuild: '{c.build_id}',\n"
            f"  plumaRequiredEpoch: {c.required_epoch},\n")


def release_file(c):
    return json.dumps({"build": c.build_id, "epoch": c.required_epoch}) + "\n"


def update_prompts(tree, c):
    # What the edits rely on: the screen and the reload they call, and the
    # button they show.
    tree.expect("src/pages/deactivatedScreen.ts", "export function showDeactivatedScreen({title, subtitle, onClick}: DeactivatedScreen) {\n")
    tree.expect("src/pages/deactivatedScreen.ts", "    closable: true,\n    onClose: onClick,\n")
    tree.expect(UPDATE_SIDEBAR, "import appNavigationController, {NavigationItem} from '@components/appNavigationController';\n")
    tree.expect(UPDATE_SIDEBAR, "      appNavigationController.reload();\n    });\n\n    sidebarHeader.nextElementSibling.append(this.updateBtn);\n")
    # The site's file: one the build keeps (ci/build.sh publishes what
    # keepAsset.js names) and the service worker does not cache.
    tree.expect("keepAsset.js", "    || asset.includes('version')\n")
    tree.expect(SERVICE_WORKER, f"    event.request.url.match({SERVICE_WORKER_CACHED})\n")
    if (tree.root / RELEASE_FILE).exists():
        raise PatchError(f"{RELEASE_FILE}: upstream ships one now; review what it is")
    for rel, old, new in (UPDATE_SIDEBAR, *UPDATE_CHECK), (UPDATE_SIDEBAR, *UPDATE_IMPORT), (UPDATE_APP, *update_app_edit(c)):
        tree.replace(rel, old, new)
    tree.replace("src/lang.ts", UPDATE_LANG_ANCHOR,
                 UPDATE_LANG_ANCHOR + "".join(line + "\n" for line in UPDATE_STRING_LINES))
    tree.write(RELEASE_FILE, release_file(c))


def verify_update_prompts(tree, c, sources):
    for rel, old, new in (UPDATE_SIDEBAR, *UPDATE_CHECK), (UPDATE_SIDEBAR, *UPDATE_IMPORT), (UPDATE_APP, *update_app_edit(c)):
        text = sources[rel]
        if text.count(new) != 1 or old in text.replace(new, ""):
            raise PatchError(f"{rel}: the edit of the update prompts is not there")
    lines = sources["src/lang.ts"].split("\n")
    for line in UPDATE_STRING_LINES:
        if lines.count(line) != 1:
            raise PatchError(f"src/lang.ts: {line.strip()[:60]!r} is not there once")
    # Nothing else asks the site for its build: upstream's own check, moved,
    # would compare a version that never changes here.
    for rel, text in sources.items():
        if re.search(r"fetch\(\s*['\"`](?:\./)?version['\"`]", text):
            raise PatchError(f"{rel}: asks the site's version, which the update prompts replace")
        if len(re.findall(r"['\"`](?:\./)?pluma-version['\"`]", text)) != (rel == UPDATE_SIDEBAR):
            raise PatchError(f"{rel}: asks pluma-version, which only the update prompts may")
    release = tree.root / RELEASE_FILE
    if not release.is_file() or release.read_text(encoding="utf-8") != release_file(c):
        raise PatchError(f"{RELEASE_FILE}: not the release of this build")


# --- HTTPS CDN (task 107 of the server repository, ADR 0071) ---------------------
# Large files come over HTTPS from a CDN that only ever holds their ciphertext;
# the key, the IV and the SHA-256 of every 128 KB come from the server over
# MTProto. The client says it can do this with "pluma_cdn": 1 in the params of
# initConnection (networker.ts:429-440 sends no params upstream), since the flag
# cdn_supported is the server's signal to redirect and upstream never sets it
# (apiFileManager.ts:480-492). upload.getFile of a document or a photo of a
# known size carries cdn_supported while the file may use the CDN; the server
# answers upload.fileCdnRedirect with a file_token "PLH1" | id[32] | expiry
# uint32 BE | URL, and the part comes from the URL (cdnHttps.ts), decrypted and
# checked before it is handed over as upload.file. The download queue
# (apiFileManager.ts:495-502), the file references (invokeApiWithReference) and
# the writers stay as upstream has them. The Service Worker streams through
# requestDocPart, which now tells the file's size, as download() does.
#
# The worker fetches the URL cross-origin: the CDN must answer CORS
# (Access-Control-Allow-Origin, and Access-Control-Expose-Headers with
# Content-Range, without which the answer is refused and the part taken from
# the server). The page's own policy (index.html) restricts no connection, and
# the server's site sets none for the web client (teamgramd/deploy/web/Caddyfile
# of the server repository): the check stops the build when upstream adds one.
# A development build also takes http:// to the host of its server URL (the
# stand on this machine); a server build takes https:// only.
CDN_HTTPS = "src/lib/appManagers/cdnHttps.ts"
API_FILE_MANAGER = "src/lib/appManagers/apiFileManager.ts"
DOCS_MANAGER = "src/lib/appManagers/appDocsManager.ts"
NETWORKER = "src/lib/mtproto/networker.ts"
CDN_HTTPS_DEV_HOST_LINE = "const DEV_HTTP_HOST = '';\n"
# The page's policy, which must leave connections to the CDN open.
PAGE_POLICY = ('    <meta http-equiv="Content-Security-Policy" content="img-src \'self\' data: blob:; '
               'media-src \'self\' data: blob:; font-src \'self\' data:; style-src \'self\' \'unsafe-inline\'; '
               'form-action \'none\'; object-src \'none\'; base-uri \'self\'">\n')
_POLICY_CONNECT = re.compile(r"Content-Security-Policy[^>]*\b(?:connect-src|default-src)\b", re.IGNORECASE)

# The client's HTTPS code, a new file of the checkout.
CDN_HTTPS_TS = r"""/*
 * pluma: large files from the HTTPS CDN of the Pluma server (ADR 0071 of the server repository).
 *
 * The server tells a session that sent "pluma_cdn" in the params of initConnection (networker.ts)
 * to take a file from its CDN: upload.getFile with cdn_supported answers upload.fileCdnRedirect
 * whose file_token is "PLH1" | id[32] | expiry, uint32 big-endian | URL, UTF-8. The CDN holds only
 * the ciphertext; the key, the IV and the SHA-256 of every 128 KB of plain text come from the
 * server over MTProto, and upload.getCdnFileHashes gives the hashes the redirect did not carry.
 * A part is fetched as an HTTP range of whole 128 KB blocks, decrypted as upload.cdnFile is
 * (AES-256-CTR, bytes 12-15 of the IV = offset / 16) and handed over as upload.file only once
 * every block matched its hash. 403 and 410 ask the server for a new URL, at most 3 times a
 * file; any other failure takes the rest of the file from the server without cdn_supported,
 * keeping what was loaded. The client never connects to the redirect's dc_id and never sends
 * upload.getCdnFile or upload.reuploadCdnFile. 3 transport failures in a row (network, timeout,
 * 5xx after a retry), each of another file, stop asking for the CDN for 10 minutes.
 */

import type {FileHash, InputFileLocation, UploadFile} from '@layer';
import makeError from '@helpers/makeError';
import subtle from '@lib/crypto/subtle';

// The parts the server hashes, and the blocks a range is made of.
const BLOCK = 128 * 1024;
const TOKEN_TAG = [0x50, 0x4C, 0x48, 0x31]; // "PLH1"
const TOKEN_HEADER = 4 + 32 + 4;
// Decrypted blocks kept for the parts of a file that share one, and the files with a CDN URL.
const CACHED_BLOCKS = 8;
const MAX_FILES = 16;
const FILE_IDLE = 5 * 60e3;
// New URLs a file may ask for; the next 403 or 410 takes it from the server.
const MAX_REFRESHES = 3;
// fetch cannot tell the connection from the wait for the answer: 10 s without a byte, before the
// headers too, and 30 s for the whole request.
const SILENCE_TIMEOUT = 10e3;
const REQUEST_TIMEOUT = 30e3;
const RETRY_DELAY_MIN = 300;
const RETRY_DELAY_SPREAD = 500;
const FAILURES_TO_PAUSE = 3;
const PAUSE = 10 * 60e3;
// How long a file that fell back is taken from the server (the server avoids the CDN as long).
const FALLEN_BACK_FOR = 60 * 60e3;
const MAX_FALLEN_BACK = 256;
const CANCEL_POLL = 200;
// The host a development build may reach over plain http:// (the stand's); none in a server build.
const DEV_HTTP_HOST = '';

export type CdnHttpsGetFile = (cdnSupported: boolean) => Promise<UploadFile>;
export type CdnHttpsGetHashes = (fileToken: Uint8Array, offset: number) => Promise<FileHash[]>;

type FailureKind = 'refresh' | 'fallback' | 'closed';

class CdnHttpsFailure {
  constructor(
    public kind: FailureKind,
    public reason: string,
    public transport = false,
    public retry = false,
    public generation = 0
  ) {}
}

type Redirect = {
  id: string,
  url: string,
  host: string,
  fileToken: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array,
  hashes: FileHash[]
};

type Fetch = {
  start: number,
  end: number,
  promise: Promise<Uint8Array[]>,
  controller: AbortController,
  waiters: number,
  settled: boolean
};

// One app-wide count: the CDN is paused for every file and every account of this worker.
let transportFailures = 0;
let pausedUntil = 0;

function now() {
  return performance.now();
}

function isPaused() {
  return pausedUntil !== 0 && now() < pausedUntil;
}

function transportSucceeded() {
  transportFailures = 0;
}

function transportFailed() {
  if(++transportFailures < FAILURES_TO_PAUSE) {
    return false;
  }

  transportFailures = 0;
  pausedUntil = now() + PAUSE;
  return true;
}

function toHex(bytes: Uint8Array) {
  let out = '';
  for(let i = 0; i < bytes.length; ++i) {
    out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
  }

  return out;
}

function sameBytes(a: Uint8Array, b: Uint8Array) {
  if(a.length !== b.length) {
    return false;
  }

  let diff = 0;
  for(let i = 0; i < a.length; ++i) {
    diff |= a[i] ^ b[i];
  }

  return diff === 0;
}

// The files the server can redirect: documents and photos, by the part of them asked for.
function fileKey(location: InputFileLocation) {
  switch(location?._) {
    case 'inputDocumentFileLocation':
    case 'inputPhotoFileLocation':
      return location._ + ':' + location.id + ':' + location.thumb_size;
    default:
      return undefined;
  }
}

// The redirect of a "PLH1" token, or undefined when the client cannot use it.
export function parseCdnHttpsRedirect(redirect: UploadFile.uploadFileCdnRedirect): Redirect {
  const token = redirect.file_token;
  if(!(token instanceof Uint8Array) || token.length <= TOKEN_HEADER ||
    TOKEN_TAG.some((byte, i) => token[i] !== byte) ||
    redirect.encryption_key?.length !== 32 || redirect.encryption_iv?.length !== 16) {
    return;
  }

  let url: string;
  try {
    url = new TextDecoder('utf-8', {fatal: true}).decode(token.subarray(TOKEN_HEADER));
  } catch(err) {
    return;
  }

  const secure = url.indexOf('https://') === 0;
  if(!secure && url.indexOf('http://') !== 0) {
    return;
  }

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch(err) {
    return;
  }

  if(!parsed.hostname || parsed.username || parsed.password || url.indexOf('#') !== -1 ||
    (!secure && (!DEV_HTTP_HOST || parsed.hostname !== DEV_HTTP_HOST))) {
    return;
  }

  return {
    id: toHex(token.subarray(4, 36)),
    url,
    host: parsed.host,
    fileToken: token,
    key: redirect.encryption_key,
    iv: redirect.encryption_iv,
    hashes: redirect.file_hashes || []
  };
}

// Waits for promise while polling checkCancel: a cancelled part leaves at once with its error.
function waitCancellable<T>(promise: Promise<T>, checkCancel: () => void, onCancel: () => void) {
  if(!checkCancel) {
    return promise;
  }

  return new Promise<T>((resolve, reject) => {
    const interval = setInterval(() => {
      try {
        checkCancel();
      } catch(err) {
        clearInterval(interval);
        onCancel();
        reject(err);
      }
    }, CANCEL_POLL);

    promise.then((value) => {
      clearInterval(interval);
      resolve(value);
    }, (err) => {
      clearInterval(interval);
      reject(err);
    });
  });
}

function sleep(ms: number, signal: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    if(signal.aborted) {
      reject(new CdnHttpsFailure('closed', 'aborted'));
      return;
    }

    const onAbort = () => {
      clearTimeout(timeout);
      reject(new CdnHttpsFailure('closed', 'aborted'));
    };
    const timeout = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal.addEventListener('abort', onAbort);
  });
}

class CdnHttpsFile {
  public url: string;
  public host: string;
  public generation = 0;
  public stale = false;
  public refreshes = 0;
  public lastUsed = now();
  private fileToken: Uint8Array;
  private key: Promise<CryptoKey>;
  private keyBytes: Uint8Array;
  private iv: Uint8Array;
  private hashes: Map<number, FileHash> = new Map();
  private hashesRequest: Promise<unknown> = Promise.resolve();
  private blocks: Map<number, Uint8Array> = new Map();
  private loading: Map<number, Fetch> = new Map();
  private transportFailed = false;
  private closed = false;

  constructor(
    public id: string,
    private size: number,
    private getHashes: CdnHttpsGetHashes,
    private log: (...args: any[]) => void
  ) {}

  // A new redirect of this file: a new URL for the parts to come; a new key drops the hashes.
  public setRedirect(redirect: Redirect, getHashes: CdnHttpsGetHashes) {
    if(!this.keyBytes || !sameBytes(this.keyBytes, redirect.key) || !sameBytes(this.iv, redirect.iv)) {
      this.keyBytes = redirect.key.slice();
      this.iv = redirect.iv.slice();
      this.key = subtle.importKey('raw', this.keyBytes as BufferSource, {name: 'AES-CTR'}, false, ['decrypt']);
      this.key.catch(() => {});
      this.hashes.clear();
    }

    this.addHashes(redirect.hashes);
    this.url = redirect.url;
    this.host = redirect.host;
    this.fileToken = redirect.fileToken;
    this.getHashes = getHashes;
    this.stale = false;
    ++this.generation;
  }

  public close() {
    if(this.closed) {
      return;
    }

    this.closed = true;
    this.blocks.clear();
    this.hashes.clear();
    for(const fetch of this.loading.values()) {
      fetch.controller.abort();
    }
    this.loading.clear();
  }

  // The bytes [offset, offset + limit) of the file, from cached blocks and ranges of the CDN.
  public async read(offset: number, limit: number, checkCancel: () => void): Promise<Uint8Array> {
    this.lastUsed = now();
    const end = Math.min(offset + limit, this.size);
    if(offset >= end) {
      return new Uint8Array(0);
    }

    const first = Math.floor(offset / BLOCK) * BLOCK;
    const needed: Array<Promise<Uint8Array>> = [];
    let run: {start: number, end: number, blocks: number[]};
    const runs: Array<typeof run> = [];
    for(let block = first; block < end; block += BLOCK) {
      const cached = this.blocks.get(block);
      if(cached) {
        this.blocks.delete(block);
        this.blocks.set(block, cached);
        needed.push(Promise.resolve(cached));
        run = undefined;
        continue;
      }

      const fetch = this.loading.get(block);
      if(fetch) {
        needed.push(this.waitBlock(fetch, block, checkCancel));
        run = undefined;
        continue;
      }

      if(!run) {
        runs.push(run = {start: block, end: block, blocks: []});
      }

      run.end = Math.min(block + BLOCK, this.size);
      run.blocks.push(needed.length);
      needed.push(undefined);
    }

    for(const {start, end, blocks} of runs) {
      const fetch = this.startFetch(start, end);
      blocks.forEach((index, i) => {
        needed[index] = this.waitBlock(fetch, start + i * BLOCK, checkCancel);
      });
    }

    const data = await Promise.all(needed);
    const bytes = new Uint8Array(end - offset);
    let at = 0;
    data.forEach((block, i) => {
      const from = i === 0 ? offset - first : 0;
      const n = Math.min(block.length - from, bytes.length - at);
      bytes.set(block.subarray(from, from + n), at);
      at += n;
    });

    return bytes;
  }

  private waitBlock(fetch: Fetch, block: number, checkCancel: () => void) {
    ++fetch.waiters;
    let left = false;
    const leave = () => {
      if(left) {
        return;
      }

      left = true;
      if(!--fetch.waiters && !fetch.settled) {
        // Nobody waits for the range any more: a part asking for it later starts its own.
        this.forget(fetch);
        fetch.controller.abort();
      }
    };

    const promise = fetch.promise.then((blocks) => blocks[(block - fetch.start) / BLOCK]);
    promise.then(leave, leave);
    return waitCancellable(promise, checkCancel, leave);
  }

  private startFetch(start: number, end: number) {
    const controller = new AbortController();
    const fetch: Fetch = {start, end, promise: undefined, controller, waiters: 0, settled: false};
    for(let block = start; block < end; block += BLOCK) {
      this.loading.set(block, fetch);
    }

    const generation = this.generation;
    fetch.promise = this.load(start, end, controller.signal, this.key, this.iv).then((blocks) => {
      if(!this.closed) {
        blocks.forEach((data, i) => this.cacheBlock(start + i * BLOCK, data));
      }

      return blocks;
    }, (err) => {
      const failure = err instanceof CdnHttpsFailure ? err : new CdnHttpsFailure('fallback', 'error');
      failure.generation = generation;
      if(controller.signal.aborted && failure.kind === 'fallback' && !failure.transport) {
        failure.kind = 'closed';
      }

      if(!this.closed) {
        this.log('cdn https', this.host, failure.reason, 'offset', start);
      }

      if(failure.transport && !this.transportFailed) {
        this.transportFailed = true;
        if(transportFailed()) {
          this.log('cdn https', this.host, 'paused');
        }
      }

      throw failure;
    });
    fetch.promise.catch(() => {}).then(() => {
      fetch.settled = true;
      this.forget(fetch);
    });

    return fetch;
  }

  private forget(fetch: Fetch) {
    for(let block = fetch.start; block < fetch.end; block += BLOCK) {
      if(this.loading.get(block) === fetch) {
        this.loading.delete(block);
      }
    }
  }

  private cacheBlock(offset: number, data: Uint8Array) {
    this.blocks.delete(offset);
    this.blocks.set(offset, data);
    if(this.blocks.size > CACHED_BLOCKS) {
      this.blocks.delete(this.blocks.keys().next().value);
    }
  }

  // The blocks [start, end) of the file, decrypted with the key and IV of the redirect the range
  // was asked under, each checked against its hash.
  private async load(start: number, end: number, signal: AbortSignal, cryptoKey: Promise<CryptoKey>, iv: Uint8Array) {
    const body = await this.download(start, end - 1, signal);
    const key = await cryptoKey;
    const blocks: Uint8Array[] = [];
    for(let offset = start; offset < end; offset += BLOCK) {
      const length = Math.min(BLOCK, end - offset);
      const counter = iv.slice();
      const n = offset / 16;
      counter[12] = (n >>> 24) & 0xFF;
      counter[13] = (n >>> 16) & 0xFF;
      counter[14] = (n >>> 8) & 0xFF;
      counter[15] = n & 0xFF;
      const cipher = body.subarray(offset - start, offset - start + length);
      const plain = new Uint8Array(await subtle.decrypt({name: 'AES-CTR', counter: counter as BufferSource, length: 128}, key, cipher as BufferSource));
      const hash = await this.hash(offset);
      const digest = new Uint8Array(await subtle.digest('SHA-256', plain as BufferSource));
      if(hash.limit !== length || !sameBytes(digest, hash.hash)) {
        throw new CdnHttpsFailure('fallback', 'hash');
      }

      blocks.push(plain);
    }

    return blocks;
  }

  private addHashes(hashes: FileHash[]) {
    for(const hash of hashes) {
      const offset = Number(hash.offset);
      if(offset % BLOCK === 0 && hash.hash?.length === 32) {
        this.hashes.set(offset, hash);
      }
    }
  }

  // The server's hash of the block at offset; upload.getCdnFileHashes, one at a time, for one
  // the redirect did not carry.
  private hash(offset: number): Promise<FileHash> {
    const hash = this.hashes.get(offset);
    if(hash) {
      return Promise.resolve(hash);
    }

    const promise = this.hashesRequest.then(async() => {
      if(this.closed) {
        throw new CdnHttpsFailure('closed', 'closed');
      }

      if(!this.hashes.has(offset)) {
        let answer: FileHash[];
        try {
          answer = await this.getHashes(this.fileToken, offset);
        } catch(err) {
          throw new CdnHttpsFailure('fallback', 'hashes');
        }

        this.addHashes(answer || []);
      }

      const hash = this.hashes.get(offset);
      if(!hash) {
        throw new CdnHttpsFailure('fallback', 'no hash');
      }

      return hash;
    });
    this.hashesRequest = promise.catch(() => {});
    return promise;
  }

  // One retry of the same range after a network failure, a silence or a 5xx.
  private async download(first: number, last: number, signal: AbortSignal) {
    for(let attempt = 0; ; ++attempt) {
      try {
        return await this.request(first, last, signal);
      } catch(err) {
        if(!(err instanceof CdnHttpsFailure) || !err.retry || attempt > 0) {
          throw err;
        }
      }

      await sleep(RETRY_DELAY_MIN + Math.floor(Math.random() * (RETRY_DELAY_SPREAD + 1)), signal);
    }
  }

  private async request(first: number, last: number, signal: AbortSignal): Promise<Uint8Array> {
    if(signal.aborted) {
      throw new CdnHttpsFailure('closed', 'aborted');
    }

    const controller = new AbortController();
    const onAbort = () => controller.abort();
    signal.addEventListener('abort', onAbort);
    let late = false, silent = false;
    const deadline = setTimeout(() => {
      late = true;
      controller.abort();
    }, REQUEST_TIMEOUT);
    let silence: ReturnType<typeof setTimeout>;
    const quiet = () => {
      clearTimeout(silence);
      silence = setTimeout(() => {
        silent = true;
        controller.abort();
      }, SILENCE_TIMEOUT);
    };

    try {
      quiet();
      // No cache, no cookies, no referrer; a redirect is never followed ('manual' shows it as an
      // opaque redirect, which 'error' would not tell from a network failure). The browser picks
      // Accept-Encoding itself: a body that is not the range byte for byte fails its length.
      const response = await fetch(this.url, {
        method: 'GET',
        headers: {'Range': `bytes=${first}-${last}`},
        mode: 'cors',
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'manual',
        referrerPolicy: 'no-referrer',
        signal: controller.signal
      });
      quiet();
      if(response.type === 'opaqueredirect') {
        this.log('cdn https', this.host, 'redirect', 'offset', first);
        throw new CdnHttpsFailure('fallback', 'redirect');
      }

      const status = response.status;
      this.log('cdn https', this.host, status, 'offset', first);
      if(status === 403 || status === 410) {
        throw new CdnHttpsFailure('refresh', 'status ' + status);
      }

      if(status >= 500 && status < 600) {
        throw new CdnHttpsFailure('fallback', 'status ' + status, true, true);
      }

      if(status !== 206) {
        throw new CdnHttpsFailure('fallback', 'status ' + status);
      }

      const range = response.headers.get('Content-Range');
      if(range?.trim() !== `bytes ${first}-${last}/${this.size}`) {
        throw new CdnHttpsFailure('fallback', 'content range');
      }

      const length = last - first + 1;
      const declared = response.headers.get('Content-Length');
      if(declared !== null && declared.trim() !== '' + length) {
        throw new CdnHttpsFailure('fallback', 'content length');
      }

      if(!response.body) {
        throw new CdnHttpsFailure('fallback', 'content length');
      }

      const body = new Uint8Array(length);
      let at = 0;
      const reader = response.body.getReader();
      for(;;) {
        const {done, value} = await reader.read();
        if(done) {
          break;
        }

        quiet();
        if(at + value.length > length) {
          reader.cancel().catch(() => {});
          throw new CdnHttpsFailure('fallback', 'content length');
        }

        body.set(value, at);
        at += value.length;
      }

      if(at !== length) {
        throw new CdnHttpsFailure('fallback', 'short body', true, true);
      }

      transportSucceeded();
      return body;
    } catch(err) {
      if(err instanceof CdnHttpsFailure) {
        throw err;
      }

      if(signal.aborted) {
        throw new CdnHttpsFailure('closed', 'aborted');
      }

      if(late) {
        throw new CdnHttpsFailure('fallback', 'deadline', true);
      }

      // A network or TLS failure, a refused CORS answer or a silence: fetch tells them apart only
      // by our own timer.
      throw new CdnHttpsFailure('fallback', silent ? 'silence' : 'network', true, true);
    } finally {
      clearTimeout(deadline);
      clearTimeout(silence);
      signal.removeEventListener('abort', onAbort);
    }
  }
}

export default class CdnHttps {
  private files: Map<string, CdnHttpsFile> = new Map();
  private fallenBack: Map<string, number> = new Map();

  constructor(private log: (...args: any[]) => void) {}

  // A part of a file: from the CDN while the file has a URL there, else upload.getFile, with
  // cdn_supported while the file may use the CDN. Nothing of the CDN reaches the caller as an
  // error: a failure there takes the part from the server.
  public async requestFilePart({location, size, offset, limit, checkCancel, getFile, getHashes}: {
    location: InputFileLocation,
    size: number,
    offset: number,
    limit: number,
    checkCancel: () => void,
    getFile: CdnHttpsGetFile,
    getHashes: CdnHttpsGetHashes
  }): Promise<UploadFile> {
    const key = fileKey(location);
    if(!key || !(size > 0)) {
      return getFile(false);
    }

    this.sweep();
    // Every pass either answers, asks for a new URL (at most MAX_REFRESHES a file) or falls back;
    // a file closed under the part (too many files at once) is asked for again a few times.
    for(let pass = 0; pass < MAX_REFRESHES + 4; ++pass) {
      checkCancel?.();
      const file = this.files.get(key);
      if(file && !file.stale) {
        const generation = file.generation;
        try {
          const bytes = await file.read(offset, limit, checkCancel);
          const result: UploadFile.uploadFile = {_: 'upload.file', type: {_: 'storage.filePartial'}, mtime: 0, bytes};
          return result;
        } catch(err) {
          if(!(err instanceof CdnHttpsFailure)) {
            throw err; // the part was cancelled
          }

          if(err.kind === 'refresh') {
            // The parts in flight under one URL all meet its expiry: the first of them asks for a
            // new URL, the rest take that one, and a 403 of a URL already replaced counts for none.
            if(!file.stale && (err.generation || generation) === file.generation && this.files.get(key) === file) {
              if(file.refreshes >= MAX_REFRESHES) {
                this.fallBack(key);
              } else {
                ++file.refreshes;
                file.stale = true;
              }
            }
          } else if(err.kind === 'fallback') {
            this.fallBack(key);
          }

          continue;
        }
      }

      const cdnSupported = this.mayUse(key);
      const result = await getFile(cdnSupported);
      if(result._ !== 'upload.fileCdnRedirect') {
        return result;
      }

      if(!cdnSupported) {
        // The server redirects only a request with cdn_supported.
        throw makeError('UNKNOWN');
      }

      const redirect = parseCdnHttpsRedirect(result);
      if(!redirect) {
        this.fallBack(key);
        continue;
      }

      let current = this.files.get(key);
      if(!current || current.id !== redirect.id) {
        current?.close();
        current = new CdnHttpsFile(redirect.id, size, getHashes, this.log);
        this.files.delete(key);
        this.files.set(key, current);
        this.evict();
      }

      current.setRedirect(redirect, getHashes);
    }

    this.fallBack(key);
    return getFile(false);
  }

  // Whether upload.getFile of this file may carry cdn_supported.
  private mayUse(key: string) {
    if(isPaused()) {
      return false;
    }

    const until = this.fallenBack.get(key);
    if(until === undefined) {
      return true;
    }

    if(now() < until) {
      return false;
    }

    this.fallenBack.delete(key);
    return true;
  }

  // The rest of the file comes from the server: what was loaded stays with the caller.
  private fallBack(key: string) {
    const file = this.files.get(key);
    if(file) {
      file.close();
      this.files.delete(key);
    }

    this.fallenBack.delete(key);
    this.fallenBack.set(key, now() + FALLEN_BACK_FOR);
    if(this.fallenBack.size > MAX_FALLEN_BACK) {
      this.fallenBack.delete(this.fallenBack.keys().next().value);
    }
  }

  private evict() {
    while(this.files.size > MAX_FILES) {
      const [key, file] = this.files.entries().next().value;
      file.close();
      this.files.delete(key);
    }
  }

  private sweep() {
    const time = now();
    for(const [key, file] of this.files) {
      if(time - file.lastUsed > FILE_IDLE) {
        file.close();
        this.files.delete(key);
      }
    }
  }
}
"""

# The edits, each (file, upstream's text, Pluma's).
CDN_HTTPS_EDITS = (
    (API_FILE_MANAGER,
     "import pause from '@helpers/schedulers/pause';\n",
     "import pause from '@helpers/schedulers/pause';\n"
     "import CdnHttps from '@appManagers/cdnHttps';\n"),
    (API_FILE_MANAGER,
     "  private webFileDcId: DcId;\n",
     "  private webFileDcId: DcId;\n"
     "  // pluma: parts of large files from the server's HTTPS CDN (cdnHttps.ts).\n"
     "  private cdnHttps = new CdnHttps((...args: any[]) => this.log(...args));\n"),
    (API_FILE_MANAGER,
     "    checkCancel,\n"
     "    floodMaxTimeout,\n"
     "    priority\n"
     "  }: {\n"
     "    dcId: DcId,\n"
     "    location: InputFileLocation,\n"
     "    offset: number,\n"
     "    limit: number,\n",
     "    checkCancel,\n"
     "    floodMaxTimeout,\n"
     "    priority,\n"
     "    size\n"
     "  }: {\n"
     "    dcId: DcId,\n"
     "    location: InputFileLocation,\n"
     "    offset: number,\n"
     "    limit: number,\n"
     "    // pluma: the file's size, which the CDN's answers must name (cdnHttps.ts); unknown, no CDN\n"
     "    size?: number,\n"),
    (API_FILE_MANAGER,
     "      callback: () => {\n"
     "        return this.apiManager.invokeApi('upload.getFile', {\n"
     "          location,\n"
     "          offset,\n"
     "          limit\n"
     "        }, {\n"
     "          dcId,\n"
     "          fileDownload: true,\n"
     "          floodMaxTimeout\n"
     "        }) as Promise<MyUploadFile>;\n"
     "      },\n",
     "      // pluma: the part may come from the server's HTTPS CDN (cdnHttps.ts); a failure there\n"
     "      // takes it from the server, as upstream does, and never reaches the caller.\n"
     "      callback: () => this.cdnHttps.requestFilePart({\n"
     "        location,\n"
     "        size,\n"
     "        offset,\n"
     "        limit,\n"
     "        checkCancel,\n"
     "        getFile: (cdnSupported) => this.apiManager.invokeApi('upload.getFile', {\n"
     "          location,\n"
     "          offset,\n"
     "          limit,\n"
     "          cdn_supported: cdnSupported || undefined\n"
     "        }, {\n"
     "          dcId,\n"
     "          fileDownload: true,\n"
     "          floodMaxTimeout\n"
     "        }),\n"
     "        getHashes: (fileToken, hashesOffset) => this.apiManager.invokeApi('upload.getCdnFileHashes', {\n"
     "          file_token: fileToken,\n"
     "          offset: hashesOffset\n"
     "        }, {\n"
     "          dcId\n"
     "        })\n"
     "      }) as Promise<MyUploadFile>,\n"),
    (API_FILE_MANAGER,
     "            limit: limitPart,\n"
     "            id,\n"
     "            queueId: options.queueId,\n"
     "            checkCancel\n"
     "          });\n",
     "            limit: limitPart,\n"
     "            id,\n"
     "            queueId: options.queueId,\n"
     "            checkCancel,\n"
     "            size // pluma: for the HTTPS CDN (cdnHttps.ts)\n"
     "          });\n"),
    (DOCS_MANAGER,
     "      location: getDocumentInputFileLocation(doc),\n"
     "      offset,\n"
     "      limit,\n",
     "      location: getDocumentInputFileLocation(doc),\n"
     "      offset,\n"
     "      limit,\n"
     "      size: doc.size, // pluma: for the HTTPS CDN (cdnHttps.ts)\n"),
    (NETWORKER,
     "            lang_code: initConnectionParams.langCode,\n"
     "            query: (serializer: TLSerialization) => {\n",
     "            lang_code: initConnectionParams.langCode,\n"
     "            // pluma: this client takes large files from the server's HTTPS CDN (cdnHttps.ts), and says which\n"
     "            // schema of the Music section it shows (plumaMusic/schema.ts).\n"
     "            params: {_: 'jsonObject', value: [{_: 'jsonObjectValue', key: 'pluma_cdn', value: {_: 'jsonNumber', value: 1}}, "
     "...getMusicInitParams()]},\n"
     "            query: (serializer: TLSerialization) => {\n"),
)

# What the edits rely on: the serializer reads a 'true' field from the object
# itself when it has no pFlags, and sets the bit of an optional field it is
# given, true or a value (the flags of cdn_supported and params), the
# schema has the fields and the method, the Service Worker routes no URL of the
# CDN (its route is the second to last part of the path: /o/<id>), and the page
# restricts no connection.
CDN_HTTPS_RELIES_ON = (
    ("src/lib/mtproto/tl_utils.ts", "    const pFlags = obj.pFlags || obj;"),
    ("src/lib/mtproto/tl_utils.ts",
     "        if(condType[1] === 'true' ? pFlags?.[param.name] : obj[param.name] !== undefined) {\n"),
    ("src/lib/mtproto/schema.ts", '{"name":"cdn_supported","type":"flags.1?true"}'),
    ("src/lib/mtproto/schema.ts", '{"name":"params","type":"flags.1?JSONValue"}'),
    ("src/lib/mtproto/schema.ts", '"method":"upload.getCdnFileHashes"'),
    (SERVICE_WORKER, "    const [scope, _params] = event.request.url.split('/').slice(-2);\n"),
    ("index.html", PAGE_POLICY),
)

# The methods of a CDN datacenter, which the client never sends, and the flag,
# which only the edit sets.
_CDN_DATACENTER_METHOD = re.compile(r"""['"`]upload\.(?:getCdnFile|reuploadCdnFile)['"`]|['"`]help\.getCdnConfig['"`]""")
_CDN_SUPPORTED = re.compile(r"\bcdn_supported\b")
_SCHEMA_FILES = ("src/layer.d.ts", "src/lib/mtproto/schema.ts")
# Log calls of the client's HTTPS code: they name the host, the status and the
# offset, never the URL, the token, the key, the IV or the bytes.
_CDN_LOG_CALL = re.compile(r"\blog\(([^\n]*)\);")
_CDN_LOG_SECRET = re.compile(r"\b(?:url|fileToken|file_token|key|keyBytes|cryptoKey|iv|counter|bytes|body|plain|cipher)\b")


def cdn_https_dev_host(c):
    """The host a development build may reach over http://: its server's."""
    if c.target != "dev":
        return None
    return re.match(r"wss?://(\[[^\]]+\]|[^/:]+)", c.server_url).group(1)


def cdn_https_file(c):
    host = cdn_https_dev_host(c)
    if host is None:
        return CDN_HTTPS_TS
    return CDN_HTTPS_TS.replace(CDN_HTTPS_DEV_HOST_LINE, f"const DEV_HTTP_HOST = '{host}';\n", 1)


def cdn_https(tree, c):
    for rel, text in CDN_HTTPS_RELIES_ON:
        tree.expect(rel, text)
    if (tree.root / CDN_HTTPS).exists():
        raise PatchError(f"{CDN_HTTPS}: upstream has a file of that name now; review it")
    if CDN_HTTPS_TS.count(CDN_HTTPS_DEV_HOST_LINE) != 1:
        raise PatchError(f"{CDN_HTTPS}: the development host line is not there once")
    for rel, old, new in CDN_HTTPS_EDITS:
        tree.replace(rel, old, new)
    tree.write(CDN_HTTPS, cdn_https_file(c))


def verify_cdn_https(tree, c, sources):
    text = sources.get(CDN_HTTPS) or ""
    if c.target == "server" and CDN_HTTPS_DEV_HOST_LINE not in text:
        raise PatchError(f"{CDN_HTTPS}: a server build takes http:// (a development build's)")
    if text != cdn_https_file(c):
        raise PatchError(f"{CDN_HTTPS}: not the client's HTTPS CDN code of ci/patch.py")
    for rel, old, new in CDN_HTTPS_EDITS:
        if sources[rel].count(new) != 1 or old in sources[rel].replace(new, ""):
            raise PatchError(f"{rel}: the edit of the HTTPS CDN is not there")
    for rel, source in sources.items():
        if rel in _SCHEMA_FILES:
            continue
        code = _COMMENT.sub("", source)
        if _CDN_DATACENTER_METHOD.search(code):
            raise PatchError(f"{rel}: sends a method of a CDN datacenter, which the client never connects to")
        found = len(_CDN_SUPPORTED.findall(code))
        if found != (rel == API_FILE_MANAGER):
            raise PatchError(f"{rel}: {found} uses of cdn_supported; only the HTTPS CDN's getFile may set it")
    if len(re.findall(r"\bpluma_cdn\b", sources[NETWORKER])) != 1:
        raise PatchError(f"{NETWORKER}: initConnection does not say pluma_cdn once")
    for m in _CDN_LOG_CALL.finditer(text):
        if _CDN_LOG_SECRET.search(m.group(1)):
            raise PatchError(f"{CDN_HTTPS}: a log line names {_CDN_LOG_SECRET.search(m.group(1)).group()!r}")
    if re.search(r"^\s*case 'o':", sources[SERVICE_WORKER], re.M):
        raise PatchError(f"{SERVICE_WORKER}: routes /o/, the path of the CDN's files")
    if _POLICY_CONNECT.search(sources["index.html"]):
        raise PatchError("index.html: the page's policy restricts connections; the CDN's host must be allowed")


# --- paths to the server (task 113 of the server repository, ADR 0073) -----------
# A page reached the server through the host it was loaded from (W-086): from
# some networks a path carries the first ~16 KB of a connection and then goes
# silent, and then the page hung. The client now probes the paths the build
# carries, the server's own URL and its edges', with the gateway's pluma.probe
# (larger than that cut), picks the one that carries best and keeps the choice
# by country (pathChoice.ts, the rules; pathSelector.ts, the probes, the timers
# and the memory). constructTelegramWebSocketUrl returns the chosen path, and a
# new choice moves every connection (TcpObfuscated.changeUrl, as upstream's
# premium_toggle does, apiManager.ts:124-141). The probes speak obfuscated2
# over the abridged transport through the WebSocket class tweb's own transport
# uses (dcConfigurator.ts:95-99), on connections of their own that close after
# the answer. What starts them: the start of the worker, a pong that keeps the
# client waiting suspect_ms with not a byte (networker.ts,
# sendPingDelayDisconnect), the browser going online or the user asking to
# reconnect (networkerFactory.forceReconnectTimeout, apiManagerProxy.ts:642-644,
# connectionStatus.ts:185) and a new country in pluma_probe of the app config
# (apiManagerMethods.ts, applyAppConfig). The page itself never moves: sign-in
# and storage stay with its host.
PATH_CHOICE = "src/lib/mtproto/pathChoice.ts"
PATH_SELECTOR = "src/lib/mtproto/pathSelector.ts"
DC_CONFIGURATOR = "src/lib/mtproto/dcConfigurator.ts"
API_MANAGER = "src/lib/appManagers/apiManager.ts"
API_MANAGER_METHODS = "src/lib/appManagers/apiManagerMethods.ts"
NETWORKER_FACTORY = "src/lib/appManagers/networkerFactory.ts"
PATHS_IMPORT = "import plumaPaths from '@lib/mtproto/pathSelector';\n"

# The rules of the choice, a new file of the checkout with no imports
# (ci/path_choice_test.mjs runs it in Node.js).
PATH_CHOICE_TS = r"""/*
 * pluma: the choice of a path to the server (task 113, ADR 0073 of the server repository).
 *
 * A path is a WebSocket URL that carries MTProto to the server's gateway: the server's own and each
 * of its edges' (a CDN, a node in another country). From some networks a path carries the first
 * ~16 KB of a connection and then goes silent, so a path is judged by a probe larger than that: on a
 * connection of its own the client sends req_pq_multi, and after resPQ
 *
 *   pluma.probe#5c316d30 nonce:int128 down:int pad:bytes = pluma.Probe;
 *
 * unencrypted, and the gateway answers with down bytes in messages
 *
 *   pluma.probeData#6ab3780b nonce:int128 seq:int total:int server_ms:long pad:bytes = pluma.ProbeData;
 *
 * of at most 16 KiB of pad each, seq 0 .. total - 1 in order. This file is what the choice is made
 * of, with no network, clock or storage of its own (pathSelector.ts has those): the messages, the
 * meter of a probe, the score of a path, the memory of paths by network and the rules that switch.
 */

export type ProbeOutcome = 'ok' | 'slow' | 'frozen' | 'failed' | 'unsupported';

export type ProbeResult = {
  outcome: ProbeOutcome,
  // req_pq_multi to resPQ, ms
  rtt: number,
  // the speed of the answer, bytes a second; 0 unknown
  bps: number,
  // the pad bytes of the answer received whole
  received: number,
  // why it did not pass, for the log
  why?: string
};

export type ProbeSettings = {
  gate_down: number,
  rank_down: number,
  up: number,
  stall_ms: number,
  deadline_ms: number,
  suspect_ms: number,
  reprobe_s: number,
  rank_min_interval_s: number,
  min_dwell_s: number,
  switch_ratio: number,
  switch_ratio_now: number,
  edge_probe_if_direct_ms: number,
  bad_ttl_s: number,
  failed_ttl_s: number,
  race_stagger_ms: number,
  confirm_s: number
};

type ProbeField = {def: number, min: number, max: number, ratio?: boolean};

// The fields of pluma_probe with the defaults of the brief and the ranges the server accepts
// (app/bff/configuration/internal/appconfig/probe.go of the server repository).
const PROBE_FIELDS: {[key in keyof ProbeSettings]: ProbeField} = {
  gate_down: {def: 65536, min: 16384, max: 524288},
  rank_down: {def: 196608, min: 16384, max: 524288},
  up: {def: 20480, min: 0, max: 65536},
  stall_ms: {def: 1500, min: 300, max: 10000},
  deadline_ms: {def: 6000, min: 1000, max: 30000},
  suspect_ms: {def: 4000, min: 1000, max: 30000},
  reprobe_s: {def: 21600, min: 600, max: 604800},
  rank_min_interval_s: {def: 1800, min: 60, max: 86400},
  min_dwell_s: {def: 600, min: 0, max: 86400},
  switch_ratio: {def: 0.7, min: 0.05, max: 0.95, ratio: true},
  switch_ratio_now: {def: 0.25, min: 0.05, max: 0.95, ratio: true},
  edge_probe_if_direct_ms: {def: 1500, min: 100, max: 60000},
  bad_ttl_s: {def: 86400, min: 60, max: 604800},
  failed_ttl_s: {def: 300, min: 10, max: 86400},
  race_stagger_ms: {def: 800, min: 0, max: 10000},
  confirm_s: {def: 60, min: 10, max: 3600}
};

function probeDefaults(): ProbeSettings {
  const out = {} as ProbeSettings;
  for(const key in PROBE_FIELDS) {
    out[key as keyof ProbeSettings] = PROBE_FIELDS[key as keyof ProbeSettings].def;
  }
  return out;
}

export const PROBE_DEFAULTS: Readonly<ProbeSettings> = Object.freeze(probeDefaults());

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof(value) === 'object' && value !== null && !Array.isArray(value);
}

/**
 * pluma_probe of the app config: the settings, each field within its range or the default, and the
 * country of the client's address ('' unknown). undefined for anything but an object of version 1.
 */
export function parseProbeConfig(value: unknown): {settings: ProbeSettings, country: string} | undefined {
  if(!isObject(value) || value.v !== 1) {
    return undefined;
  }

  const settings = probeDefaults();
  for(const key in PROBE_FIELDS) {
    const field = PROBE_FIELDS[key as keyof ProbeSettings];
    const x = value[key];
    if(typeof(x) === 'number' && Number.isFinite(x) && x >= field.min && x <= field.max && (field.ratio || Number.isInteger(x))) {
      settings[key as keyof ProbeSettings] = x;
    }
  }

  // A probe that may stall as long as it may last, or a ratio that switches at once above the one that
  // waits for a second probe, is not one the server sends: the pairs go back to the defaults.
  if(settings.deadline_ms <= settings.stall_ms) {
    settings.deadline_ms = PROBE_FIELDS.deadline_ms.def;
    settings.stall_ms = PROBE_FIELDS.stall_ms.def;
  }
  if(settings.switch_ratio_now >= settings.switch_ratio) {
    settings.switch_ratio_now = PROBE_FIELDS.switch_ratio_now.def;
    settings.switch_ratio = PROBE_FIELDS.switch_ratio.def;
  }

  const country = typeof(value.country) === 'string' && /^[A-Z]{2}$/.test(value.country) ? value.country : '';
  return {settings, country};
}

/**
 * pluma_edge of the app config (version 1, ADR 0072 of the server repository): whether the country
 * of the client starts with the edges, and the edges it lists, in its order, of those the build
 * carries (an edge the build does not know is never reached). undefined for anything else.
 */
export function parseEdgeConfig(value: unknown, built: readonly string[]): {edgesFirst: boolean, edges: string[]} | undefined {
  if(!isObject(value) || value.v !== 1 || !Array.isArray(value.ws) || !Array.isArray(value.order)) {
    return undefined;
  }

  const edges: string[] = [];
  for(const url of value.ws) {
    if(typeof(url) === 'string' && built.includes(url) && !edges.includes(url)) {
      edges.push(url);
    }
  }

  return {edgesFirst: value.order[0] === 'edge', edges};
}

// --- messages ------------------------------------------------------------------------------------

const CRC_REQ_PQ_MULTI = 0xbe7e8ef1;
const CRC_RES_PQ = 0x05162463;
const CRC_PROBE = 0x5c316d30;
const CRC_PROBE_DATA = 0x6ab3780b;
const PROBE_CHUNK = 16384;
const PROBE_MIN_DOWN = 16384;
const PROBE_MAX_DOWN = 524288;
const HEADER = 20; // auth_key_id, msg_id, message_data_length

/** The bytes the gateway sends for down asked. */
export function clampDown(down: number) {
  return Math.min(Math.max(down, PROBE_MIN_DOWN), PROBE_MAX_DOWN);
}

/**
 * An unencrypted message: auth_key_id 0, a msg_id of the time now (unix ms) as req_pq's is, the
 * length and the data.
 */
export function plainMessage(data: Uint8Array, now: number) {
  const out = new Uint8Array(HEADER + data.length);
  const view = new DataView(out.buffer);
  const seconds = Math.floor(now / 1000);
  const fraction = Math.floor((now - seconds * 1000) / 1000 * 0x100000000);
  view.setUint32(8, (fraction & ~3) >>> 0, true);
  view.setUint32(12, seconds >>> 0, true);
  view.setUint32(16, data.length, true);
  out.set(data, HEADER);
  return out;
}

/** req_pq_multi#be7e8ef1 nonce:int128 */
export function reqPqMulti(nonce: Uint8Array) {
  const out = new Uint8Array(4 + 16);
  new DataView(out.buffer).setUint32(0, CRC_REQ_PQ_MULTI, true);
  out.set(nonce, 4);
  return out;
}

/** pluma.probe#5c316d30 nonce:int128 down:int pad:bytes */
export function probeRequest(nonce: Uint8Array, down: number, pad: Uint8Array) {
  const prefix = pad.length < 254 ? 1 : 4;
  const padSize = (prefix + pad.length + 3) & ~3;
  const out = new Uint8Array(4 + 16 + 4 + padSize);
  const view = new DataView(out.buffer);
  view.setUint32(0, CRC_PROBE, true);
  out.set(nonce, 4);
  view.setInt32(20, down, true);
  if(prefix === 1) {
    out[24] = pad.length;
  } else {
    out[24] = 254;
    out[25] = pad.length & 0xff;
    out[26] = (pad.length >> 8) & 0xff;
    out[27] = (pad.length >> 16) & 0xff;
  }
  out.set(pad, 24 + prefix);
  return out;
}

/**
 * The packets of the gateway's abridged transport, however the stream is cut: a length byte below
 * 127 (in words), or 127 and three bytes of it.
 */
export class AbridgedReader {
  private buffer = new Uint8Array(0);

  public push(bytes: Uint8Array): Uint8Array[] {
    const joined = new Uint8Array(this.buffer.length + bytes.length);
    joined.set(this.buffer);
    joined.set(bytes, this.buffer.length);

    const packets: Uint8Array[] = [];
    let offset = 0;
    while(offset < joined.length) {
      let length: number, start: number;
      if(joined[offset] < 0x7f) {
        length = joined[offset] * 4;
        start = offset + 1;
      } else if(joined[offset] === 0x7f) {
        if(joined.length - offset < 4) {
          break;
        }
        length = (joined[offset + 1] | (joined[offset + 2] << 8) | (joined[offset + 3] << 16)) * 4;
        start = offset + 4;
      } else {
        throw new Error('not an abridged packet');
      }

      if(joined.length - start < length) {
        break;
      }
      packets.push(joined.slice(start, start + length));
      offset = start + length;
    }

    this.buffer = joined.slice(offset);
    return packets;
  }
}

/** The data of an unencrypted message, undefined for anything else. */
export function plainData(packet: Uint8Array) {
  if(packet.length < HEADER) {
    return undefined;
  }
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  if(view.getUint32(0, true) !== 0 || view.getUint32(4, true) !== 0) {
    return undefined;
  }
  const length = view.getUint32(16, true);
  if(length > packet.length - HEADER) {
    return undefined;
  }
  return packet.subarray(HEADER, HEADER + length);
}

function sameBytes(a: Uint8Array, b: Uint8Array) {
  if(a.length !== b.length) {
    return false;
  }
  for(let i = 0; i < a.length; ++i) {
    if(a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

/** Whether data is resPQ (up to its nonce) of the req_pq_multi with nonce. */
export function isResPQ(data: Uint8Array, nonce: Uint8Array) {
  return data.length >= 4 + 16 &&
    new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(0, true) === CRC_RES_PQ &&
    sameBytes(data.subarray(4, 20), nonce);
}

/** pluma.probeData of the probe with nonce: its seq, total and the length of its pad, or why not. */
export function parseProbeData(data: Uint8Array, nonce: Uint8Array): {seq: number, total: number, pad: number} | string {
  if(data.length < 4 + 16 + 4 + 4 + 8 + 4) {
    return 'short message';
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if(view.getUint32(0, true) !== CRC_PROBE_DATA) {
    return 'not pluma.probeData';
  }
  if(!sameBytes(data.subarray(4, 20), nonce)) {
    return 'pluma.probeData of another probe';
  }
  const seq = view.getInt32(20, true);
  const total = view.getInt32(24, true);
  let pad: number, prefix: number;
  if(data[36] < 254) {
    pad = data[36];
    prefix = 1;
  } else if(data[36] === 254) {
    pad = data[37] | (data[38] << 8) | (data[39] << 16);
    prefix = 4;
  } else {
    return 'bad pad';
  }
  if(36 + prefix + pad > data.length) {
    return 'pad past the message';
  }
  return {seq, total, pad};
}

/**
 * What the answer to a probe of down bytes must be: total messages, seq in order, the pads adding up
 * to the bytes the gateway sends. Fed the parsed messages one by one; says 'more', 'done' or why not.
 */
export class ProbeAnswer {
  private next = 0;
  private total = 0;
  public received = 0;
  private down: number;

  constructor(down: number) {
    this.down = clampDown(down);
  }

  public add(message: {seq: number, total: number, pad: number}): 'more' | 'done' | string {
    if(message.total < 1 || message.seq !== this.next || (this.total && message.total !== this.total)) {
      return `pluma.probeData ${message.seq} of ${message.total} after ${this.next} of ${this.total}`;
    }
    this.total = message.total;
    this.received += message.pad;
    ++this.next;
    if(message.seq < message.total - 1) {
      return 'more';
    }
    return this.received === this.down ? 'done' : `${this.received} bytes of ${this.down}`;
  }
}

// --- the meter -----------------------------------------------------------------------------------

/**
 * The timing of a probe by the bytes as they arrive. frozen: the path carried something (the
 * WebSocket handshake, resPQ, a part of the answer), then nothing for the stall time, counted from
 * the later of the last byte and the request written plus the round trip; slow: by the deadline not
 * all came, but the bytes kept coming; failed: not a byte by the deadline.
 */
export class ProbeMeter {
  private stall: number;
  private seen = false;
  private lastByte = 0;
  private from = 0;
  private deadline = 0;
  private answering = false;
  private firstAt = 0;
  private firstBytes = 0;
  private lastAt = 0;
  public answerBytes = 0;

  constructor(stall: number) {
    this.stall = stall;
  }

  /** The connection is open: the path answered its handshake. */
  public opened(now: number) {
    this.seen = true;
    this.lastByte = now;
  }

  public bytes(now: number, n: number) {
    this.seen = true;
    this.lastByte = now;
    if(this.answering) {
      if(!this.answerBytes) {
        this.firstAt = now;
        this.firstBytes = n;
      }
      this.answerBytes += n;
      this.lastAt = now;
    }
  }

  /** A request written at sent, answered after rtt at the earliest, wholly by deadline. */
  public wait(sent: number, rtt: number, deadline: number, answer: boolean) {
    this.from = sent + rtt;
    this.deadline = deadline;
    this.answering = answer;
  }

  public check(now: number): 'frozen' | 'slow' | 'failed' | undefined {
    if(this.seen && now - Math.max(this.from, this.lastByte) >= this.stall) {
      return 'frozen';
    }
    if(now >= this.deadline) {
      return this.seen ? 'slow' : 'failed';
    }
    return undefined;
  }

  /** The bytes after the first read of the answer over the time from it to the last one. */
  public bps() {
    const span = this.lastAt - this.firstAt;
    return this.answerBytes > this.firstBytes && span > 0 ? (this.answerBytes - this.firstBytes) / span * 1000 : 0;
  }
}

// --- the score and the memory --------------------------------------------------------------------

// The score of a path is the time of a notional 256 KiB answer: its round trip and the bytes at its
// speed, in ms.
const SCORE_BYTES = 256 * 1024;
// Scores within this ratio are a tie, which the order of the country breaks.
const TIE_RATIO = 0.7;
// The probes a path's losses are counted over, and the losses that double its score.
const HISTORY = 4;
const LOSSES = 2;
const MAX_NETWORKS = 16;
const FRESH = 7 * 86400e3;

export function pathScore(result: ProbeResult) {
  return passed(result) && result.bps > 0 ? result.rtt + SCORE_BYTES / result.bps * 1000 : Infinity;
}

/** Whether a probe found the path carrying: all the bytes, or some of them still coming. */
export function passed(result: ProbeResult) {
  return result.outcome === 'ok' || result.outcome === 'slow';
}

export type PathRecord = {
  // the score of the last probe that passed
  score?: number,
  outcome: ProbeOutcome,
  at: number,
  // the outcomes of the last probes, the latest last
  history: ProbeOutcome[],
  // out of races until then: frozen (bad_ttl_s), failed while others carried (failed_ttl_s)
  excludedUntil?: number
};

export type NetworkRecord = {
  at: number,
  best?: string,
  // the last ranking probes, the last switch
  ranked?: number,
  switched?: number,
  // a path that won a ranking by switch_ratio once, waiting for the second win
  pending?: {url: string, at: number},
  paths: {[url: string]: PathRecord}
};

export type PathMemory = {
  v: 1,
  // the country of the last app config
  country?: string,
  networks: {[key: string]: NetworkRecord}
};

const OUTCOMES: ProbeOutcome[] = ['ok', 'slow', 'frozen', 'failed', 'unsupported'];

function isTime(x: unknown): x is number {
  return typeof(x) === 'number' && Number.isFinite(x) && x >= 0;
}

/** The memory as storage kept it, of the paths this build has; anything else is dropped. */
export function readMemory(value: unknown, paths: readonly string[]): PathMemory {
  const memory: PathMemory = {v: 1, networks: {}};
  if(!isObject(value) || value.v !== 1 || !isObject(value.networks)) {
    return memory;
  }
  if(typeof(value.country) === 'string' && /^([A-Z]{2})?$/.test(value.country)) {
    memory.country = value.country;
  }

  for(const key in value.networks) {
    const net = value.networks[key];
    if(!isObject(net) || !isTime(net.at) || !isObject(net.paths) || !/^([A-Z]{2})?$/.test(key)) {
      continue;
    }
    const record: NetworkRecord = {at: net.at, paths: {}};
    if(typeof(net.best) === 'string' && paths.includes(net.best)) record.best = net.best;
    if(isTime(net.ranked)) record.ranked = net.ranked;
    if(isTime(net.switched)) record.switched = net.switched;
    if(isObject(net.pending) && typeof(net.pending.url) === 'string' && paths.includes(net.pending.url) && isTime(net.pending.at)) {
      record.pending = {url: net.pending.url, at: net.pending.at};
    }
    for(const url in net.paths) {
      const path = net.paths[url];
      if(!paths.includes(url) || !isObject(path) || !OUTCOMES.includes(path.outcome as ProbeOutcome) || !isTime(path.at) || !Array.isArray(path.history)) {
        continue;
      }
      const out: PathRecord = {
        outcome: path.outcome as ProbeOutcome,
        at: path.at,
        history: path.history.filter((x): x is ProbeOutcome => OUTCOMES.includes(x as ProbeOutcome)).slice(-HISTORY)
      };
      if(isTime(path.score)) out.score = path.score;
      if(isTime(path.excludedUntil)) out.excludedUntil = path.excludedUntil;
      record.paths[url] = out;
    }
    memory.networks[key] = record;
  }

  evict(memory);
  return memory;
}

function evict(memory: PathMemory) {
  const keys = Object.keys(memory.networks).sort((a, b) => memory.networks[b].at - memory.networks[a].at);
  for(const key of keys.slice(MAX_NETWORKS)) {
    delete memory.networks[key];
  }
}

/** The record of a network, made when there is none; the least recent go beyond MAX_NETWORKS. */
export function networkRecord(memory: PathMemory, key: string, now: number) {
  let net = memory.networks[key];
  if(!net) {
    net = memory.networks[key] = {at: now, paths: {}};
    evict(memory);
  }
  return net;
}

/** Whether a network's record is recent enough to start with its best path. */
export function isFresh(net: NetworkRecord | undefined, now: number): net is NetworkRecord {
  return !!net && now - net.at < FRESH;
}

export function isExcluded(net: NetworkRecord | undefined, url: string, now: number) {
  const until = net?.paths[url]?.excludedUntil;
  return until !== undefined && now < until;
}

/**
 * Keeps a probe of a path. A frozen path is out of races for bad_ttl_s, a failed one for
 * failed_ttl_s; a path that passes is back. Called only when some path of the round carried: when
 * none did, the network is down, not the paths. An unsupported probe is no verdict and is not kept.
 */
export function recordProbe(net: NetworkRecord, url: string, result: ProbeResult, now: number, settings: ProbeSettings) {
  if(result.outcome === 'unsupported') {
    return;
  }
  const path = net.paths[url] ??= {outcome: result.outcome, at: now, history: []};
  path.outcome = result.outcome;
  path.at = now;
  path.history = path.history.concat(result.outcome).slice(-HISTORY);
  if(passed(result)) {
    const score = pathScore(result);
    if(score !== Infinity) {
      path.score = score;
    }
    delete path.excludedUntil;
  } else {
    path.excludedUntil = now + (result.outcome === 'frozen' ? settings.bad_ttl_s : settings.failed_ttl_s) * 1000;
  }
  net.at = now;
}

/** The score of a path as the choice takes it: doubled with LOSSES of its last HISTORY probes not ok. */
export function effectiveScore(path: PathRecord | undefined) {
  if(!path || path.score === undefined) {
    return Infinity;
  }
  const losses = path.history.filter((outcome) => outcome !== 'ok').length;
  return losses >= LOSSES ? path.score * 2 : path.score;
}

/** The paths in the order of the country: the edges first where it starts with them, else the server. */
export function preference(server: string, edges: readonly string[], edgesFirst: boolean) {
  return edgesFirst ? [...edges, server] : [server, ...edges];
}

/** The best of scored paths: the lowest score, unless one before it in preference is within a tie. */
export function pickBest(scored: {url: string, score: number}[], order: readonly string[]) {
  const finite = scored.filter((x) => x.score !== Infinity);
  if(!finite.length) {
    return undefined;
  }
  const min = Math.min(...finite.map((x) => x.score));
  const rank = (url: string) => {
    const i = order.indexOf(url);
    return i < 0 ? order.length : i;
  };
  return finite
  .filter((x) => x.score * TIE_RATIO <= min)
  .sort((a, b) => rank(a.url) - rank(b.url) || a.score - b.score)[0].url;
}

/**
 * The probes of a race, in two groups: the first starts at once, the second after race_stagger_ms
 * while no path has passed, or as soon as the first group is out. The first group is the current
 * path and the network's best when it has a fresh one, else the current path and the first group of
 * the country's order. Paths out of races here are left out while any other is left.
 */
export function racePlan(o: {
  candidates: readonly string[],
  current: string,
  best?: string,
  first: readonly string[],
  excluded: (url: string) => boolean
}) {
  let candidates = o.candidates.filter((url) => !o.excluded(url));
  if(!candidates.length) {
    candidates = o.candidates.slice();
  }
  const wanted = [o.current, ...(o.best ? [o.best] : o.first)];
  const now = candidates.filter((url) => wanted.includes(url));
  const later = candidates.filter((url) => !now.includes(url));
  return now.length ? {now, later} : {now: later, later: [] as string[]};
}

/** Whether a ranking probes the other edges too: the country starts with them, or the server's own path is poor. */
export function rankEdgesToo(edgesFirst: boolean, direct: ProbeResult | undefined, settings: ProbeSettings) {
  return edgesFirst || !direct || !passed(direct) || pathScore(direct) > settings.edge_probe_if_direct_ms;
}

export type RankDecision =
  {kind: 'stay'} |
  {kind: 'switch', url: string, emergency: boolean} |
  {kind: 'confirm', url: string};

/**
 * What a ranking means, its probes kept in net. The current path failing is an emergency: the best
 * other that passed at once. Otherwise the best other takes over when its score is at most
 * switch_ratio_now of the current one's, or at most switch_ratio of it in two rankings in a row (the
 * second confirm_s after the first; a win is kept as pending), and min_dwell_s after the last switch.
 */
export function decideRank(o: {
  net: NetworkRecord,
  current: string,
  results: Map<string, ProbeResult>,
  order: readonly string[],
  now: number,
  settings: ProbeSettings
}): RankDecision {
  const {net, current, settings, now} = o;
  const others = [...o.results.entries()]
  .filter(([url, result]) => url !== current && passed(result))
  .map(([url]) => ({url, score: effectiveScore(net.paths[url])}));
  const best = pickBest(others, o.order);
  const currentResult = o.results.get(current);

  if(currentResult && !passed(currentResult) && currentResult.outcome !== 'unsupported') {
    delete net.pending;
    return best ? {kind: 'switch', url: best, emergency: true} : {kind: 'stay'};
  }
  // Without a probe of the current path that passed there is nothing to compare with.
  if(!currentResult || !passed(currentResult)) {
    return {kind: 'stay'};
  }

  const currentScore = effectiveScore(net.paths[current]);
  const bestScore = best ? effectiveScore(net.paths[best]) : Infinity;
  if(!best || bestScore === Infinity || bestScore > settings.switch_ratio * currentScore) {
    delete net.pending;
    return {kind: 'stay'};
  }

  if(now - (net.switched ?? 0) < settings.min_dwell_s * 1000) {
    return {kind: 'stay'};
  }

  const confirmed = net.pending?.url === best && now - net.pending.at <= 2 * settings.confirm_s * 1000;
  if(bestScore <= settings.switch_ratio_now * currentScore || confirmed) {
    delete net.pending;
    return {kind: 'switch', url: best, emergency: false};
  }

  net.pending = {url: best, at: now};
  return {kind: 'confirm', url: best};
}
"""

# The probes and the switches, a new file of the checkout.
PATH_SELECTOR_TS = r"""/*
 * pluma: the path to the server this worker connects by (task 113, ADR 0073 of the server repository).
 *
 * The paths are the server's own WebSocket URL and its edges', all of them URLs the build carries
 * (dcConfigurator.ts). A page starts on the path of its host (the edge it was loaded from, or the
 * server), or on the best path of its network when it has a fresh one, and probes the paths at once,
 * each on a connection of its own (pathChoice.ts): the first that carries the whole gate probe wins,
 * and the current path keeps its place if it passes within race_stagger_ms of the winner. Five
 * seconds later, and every reprobe_s, a ranking probe of the server's path and the current one (of
 * the other edges too where the country starts with them or the server's path is poor) may move
 * every connection to a path that is clearly better. A pong that keeps the client waiting
 * suspect_ms with not a byte, the browser going online, and a new country in the app config run the
 * race again. The memory of paths is by country, the only thing a browser tells of its network, and
 * it is kept in localStorage.
 */

import ctx from '@environment/ctx';
import {getEnvironment} from '@environment/utils';
import {IS_WEB_WORKER} from '@helpers/context';
import randomize from '@helpers/array/randomize';
import LocalStorageController from '@lib/localStorage';
import {logger} from '@lib/logger';
import abridgedPacketCodec from '@lib/mtproto/transports/abridged';
import Obfuscation from '@lib/mtproto/transports/obfuscation';
import Socket from '@lib/mtproto/transports/websocket';
import SocketProxied from '@lib/mtproto/transports/socketProxied';
import type {MTConnection, MTConnectionConstructable} from '@lib/mtproto/transports/transport';
import {
  AbridgedReader, PathMemory, ProbeAnswer, ProbeMeter, ProbeOutcome, ProbeResult, ProbeSettings,
  PROBE_DEFAULTS, decideRank, isExcluded, isFresh, isResPQ, networkRecord, parseEdgeConfig, parseProbeConfig,
  parseProbeData, passed, plainData, plainMessage, preference, probeRequest, racePlan, rankEdgesToo,
  readMemory, recordProbe, reqPqMulti
} from '@lib/mtproto/pathChoice';

export type PathSwitcher = {
  // moves every connection of an account to url
  switchTo: (url: string) => void,
  // whether a file is being loaded or sent
  busy: () => boolean,
  // asks the server for the app config again
  refreshAppConfig: () => void
};

type PathStorage = {pluma_paths: PathMemory};

const LAUNCH_RANK_DELAY = 5e3;
// A change of network runs the race and a ranking at most this often, a suspect pong the race.
const NETWORK_INTERVAL = 2 * 60e3;
const SUSPECT_INTERVAL = 60e3;
// A ranking's switch waits for the end of a file's transfer this long at most.
const BUSY_WAIT = 2 * 60e3;
const BUSY_RETRY = 5e3;
// A race no path passed runs again after this, doubled each time.
const RACE_RETRY_MIN = 2e3;
const RACE_RETRY_MAX = 5 * 60e3;
const METER_TICK = 50;

/** The connection tweb's own WebSocket transport would make (dcConfigurator.ts, transportSocket). */
function connectionClass(): MTConnectionConstructable {
  if(import.meta.env.VITE_MTPROTO_SW || !import.meta.env.VITE_SAFARI_PROXY_WEBSOCKET) {
    return Socket;
  }
  return (getEnvironment().IS_SAFARI && IS_WEB_WORKER && typeof(SocketProxied) !== 'undefined') ? SocketProxied : Socket;
}

/**
 * Probes the path url: req_pq_multi and, after resPQ, pluma.probe for down bytes with up bytes of
 * random pad, over obfuscated2 and the abridged transport as TcpObfuscated speaks them. A gateway
 * that closes the connection after resPQ with not a byte of the answer has no probes (or refused
 * this one): unsupported, no verdict on the path.
 */
function probePath(url: string, down: number, up: number, settings: ProbeSettings): Promise<ProbeResult> {
  return new Promise((resolve) => {
    const started = Date.now();
    const meter = new ProbeMeter(settings.stall_ms);
    meter.wait(started, 0, started + settings.deadline_ms, false);
    const reader = new AbridgedReader();
    const answer = new ProbeAnswer(down);
    const obfuscation = new Obfuscation();
    const nonce = randomize(new Uint8Array(16));
    let state: 'connecting' | 'resPQ' | 'probe' = 'connecting';
    let requested = 0, rtt = 0, finished = false;
    // obfuscated2 is a stream: what is encoded and decoded goes in order.
    let sending = Promise.resolve();
    let receiving = Promise.resolve();

    const connection: MTConnection = new (connectionClass())(1, url, '-P');

    const finish = (outcome: ProbeOutcome, why?: string) => {
      if(finished) {
        return;
      }
      finished = true;
      clearInterval(timer);
      connection.removeEventListener('open', onOpen);
      connection.removeEventListener('message', onMessage);
      connection.removeEventListener('close', onClose);
      connection.close();
      obfuscation.destroy();
      resolve({outcome, rtt, bps: meter.bps(), received: answer.received, why});
    };

    const send = (body: Uint8Array) => {
      sending = sending.then(async() => {
        const encoded = await obfuscation.encode(abridgedPacketCodec.encodePacket(plainMessage(body, Date.now())));
        if(!finished) {
          connection.send(encoded);
        }
      });
      sending.catch((err) => finish('failed', String(err)));
    };

    const onPacket = (packet: Uint8Array, at: number) => {
      // A transport error instead of the answer: the gateway refused this probe.
      if(packet.length === 4) {
        finish(state === 'probe' && !answer.received ? 'unsupported' : 'failed', 'a transport error');
        return;
      }
      const data = plainData(packet);
      if(!data) {
        finish('failed', 'not an unencrypted message');
        return;
      }

      if(state === 'resPQ') {
        if(!isResPQ(data, nonce)) {
          finish('failed', 'req_pq_multi not answered by its resPQ');
          return;
        }
        rtt = at - requested;
        state = 'probe';
        const now = Date.now();
        meter.wait(now, rtt, now + settings.deadline_ms, true);
        send(probeRequest(nonce, down, randomize(new Uint8Array(up))));
        return;
      }

      const message = parseProbeData(data, nonce);
      const progress = typeof(message) === 'string' ? message : answer.add(message);
      if(progress === 'done') {
        finish('ok');
      } else if(progress !== 'more') {
        finish('failed', progress);
      }
    };

    const onOpen = () => {
      meter.opened(Date.now());
      sending = sending.then(async() => {
        const init = await obfuscation.init(abridgedPacketCodec);
        if(finished) {
          return;
        }
        connection.send(init);
        requested = Date.now();
        state = 'resPQ';
        meter.wait(requested, requested - started, requested + settings.deadline_ms, false);
      });
      send(reqPqMulti(nonce));
    };

    const onMessage = (buffer: ArrayBuffer) => {
      const at = Date.now();
      meter.bytes(at, buffer.byteLength);
      receiving = receiving.then(async() => {
        const data = await obfuscation.decode(new Uint8Array(buffer));
        for(const packet of reader.push(data)) {
          if(finished) {
            return;
          }
          onPacket(packet, at);
        }
      });
      receiving.catch((err) => finish('failed', String(err)));
    };

    const onClose = () => {
      // What came before the close is read first.
      const closed = () => finish(state === 'probe' && !meter.answerBytes ? 'unsupported' : 'failed', 'closed');
      receiving.then(closed, closed);
    };

    const timer = ctx.setInterval(() => {
      const outcome = meter.check(Date.now());
      if(outcome) {
        // No resPQ by the deadline is no answer to measure.
        finish(outcome === 'slow' && state !== 'probe' ? 'failed' : outcome, state);
      }
    }, METER_TICK);

    connection.addEventListener('open', onOpen);
    connection.addEventListener('message', onMessage);
    connection.addEventListener('close', onClose);
  });
}

/** The host of a path, which is all the log names of it. */
function host(url: string) {
  return url.slice(url.indexOf('//') + 2).split('/')[0];
}

function describe(result: ProbeResult) {
  return `${result.outcome} rtt=${result.rtt}ms bps=${Math.round(result.bps)}` + (result.why ? ` (${result.why})` : '');
}

export class PathSelector {
  private log = logger('PATHS');
  private storage: LocalStorageController<PathStorage>;
  private started = false;
  private server: string;
  private edges: string[] = [];
  private page: string;
  private current: string;

  private settings: ProbeSettings = {...PROBE_DEFAULTS};
  private country: string;
  // pluma_edge of the last app config, read against the build's edges
  private edgeValue: unknown;
  private appConfigHash: number;
  private memory: PathMemory = {v: 1, networks: {}};
  private loaded = false;
  // Until when the probes rest (Date.now()): the gateway closed right after resPQ. It does so when it
  // knows no probe and when its limits refuse one (the server's task 113 brief, «Контракт пробы»),
  // so the rest lasts until the next app config or failed_ttl_s, not for good.
  private unsupportedUntil = 0;

  private switchers = new Set<PathSwitcher>();
  private racing: Promise<boolean>;
  private ranking: Promise<void>;
  private raceRetry = RACE_RETRY_MIN;
  private raceRetryTimer: number;
  private rankTimer: number;
  // the rankings are scheduled: the first LAUNCH_RANK_DELAY after a race that carried, then each
  // after the last
  private rankArmed = false;
  private pendingSwitch: string;
  private busySince = 0;
  private lastNetworkChange = 0;
  private lastSuspect = 0;

  /**
   * The path to connect by. The first call, from the worker that makes the transports, starts the
   * choice among the server's own URL and its edges' (by host).
   */
  public url(server: string, edges: Map<string, string>) {
    if(!this.started) {
      this.start(server, edges);
    }
    return this.current;
  }

  public addSwitcher(switcher: PathSwitcher) {
    this.switchers.add(switcher);
  }

  /** The time a pong may keep the client waiting with not a byte before the path is suspect. */
  public suspectAfter() {
    return this.settings.suspect_ms;
  }

  /** pluma_probe and pluma_edge of an app config, the cached one at start included. */
  public setAppConfig(appConfig: {[key: string]: unknown, hash?: number}) {
    const probe = parseProbeConfig(appConfig.pluma_probe);
    this.settings = probe ? probe.settings : {...PROBE_DEFAULTS};
    this.edgeValue = appConfig.pluma_edge;
    if(appConfig.hash !== this.appConfigHash) {
      this.appConfigHash = appConfig.hash;
      if(this.unsupportedUntil) {
        // The server may answer probes now.
        this.unsupportedUntil = 0;
        clearTimeout(this.raceRetryTimer);
        if(this.loaded) {
          this.begin('config');
        }
      }
    }

    if(probe && probe.country !== this.country) {
      const known = this.country !== undefined;
      this.country = probe.country;
      if(this.loaded) {
        this.memory.country = probe.country;
        this.save();
      }
      if(known) {
        this.log('the country changed');
        this.networkChanged();
      }
    }
  }

  /** The browser came online, or the user asked to reconnect. */
  public networkChanged() {
    const now = Date.now();
    if(!this.active() || !this.loaded || now - this.lastNetworkChange < NETWORK_INTERVAL) {
      return;
    }
    this.lastNetworkChange = now;
    this.refreshAppConfig();
    this.race('network').then((carried) => {
      if(carried) {
        this.rank('network');
      }
    });
  }

  /** A pong kept the client waiting suspect_ms with not a byte. */
  public suspect() {
    const now = Date.now();
    if(!this.active() || !this.loaded || now - this.lastSuspect < SUSPECT_INTERVAL) {
      return;
    }
    this.lastSuspect = now;
    this.log('no answer on the current path, probing the paths');
    this.race('suspect');
  }

  private start(server: string, edges: Map<string, string>) {
    this.started = true;
    this.server = server;
    this.edges = [...edges.values()];
    // A page loaded from one of the server's edges reached the server through it; in a worker location
    // is the worker's, of the page's origin (config/app.ts reads it there too).
    this.current = this.page = edges.get(location.host) ?? server;
    if(!this.edges.length) {
      return;
    }

    this.storage = new LocalStorageController<PathStorage>();
    this.storage.get('pluma_paths').then((value) => {
      this.memory = readMemory(value, this.paths());
    }, (err) => {
      this.log.error('cannot read the paths', err);
    }).finally(() => {
      this.loaded = true;
      this.country ??= this.memory.country;
      this.memory.country = this.country;
      this.begin('launch');
    });
  }

  /** The race at start, or when the server may answer probes again; the rankings follow it. */
  private begin(why: string) {
    this.race(why).then((carried) => {
      if(carried && why === 'launch') {
        // The only sign of a new network a browser gives at start is the country of the app config.
        this.refreshAppConfig();
      }
    });
  }

  private markUnsupported() {
    this.unsupportedUntil = Date.now() + this.settings.failed_ttl_s * 1000;
  }

  private active() {
    return this.started && this.edges.length > 0 && Date.now() >= this.unsupportedUntil;
  }

  private paths() {
    return [this.server, ...this.edges];
  }

  private key() {
    return this.country ?? '';
  }

  /** pluma_edge: whether the country starts with the edges, and its edges; without it, every edge, the server first. */
  private edgeConfig() {
    return parseEdgeConfig(this.edgeValue, this.edges) ?? {edgesFirst: false, edges: this.edges};
  }

  private edgesFirst() {
    return this.edgeConfig().edgesFirst;
  }

  /** The paths in the country's order: its edges, the page's own path and the current one always. */
  private candidates() {
    const out = preference(this.server, this.edgeConfig().edges, this.edgesFirst());
    for(const url of [this.page, this.current]) {
      if(!out.includes(url)) {
        out.push(url);
      }
    }
    return out;
  }

  private firstGroup() {
    const config = this.edgeConfig();
    return config.edgesFirst ? config.edges : [this.server];
  }

  private refreshAppConfig() {
    this.switchers.forEach((switcher) => switcher.refreshAppConfig());
  }

  private save() {
    this.storage.set({pluma_paths: this.memory}).catch((err) => {
      this.log.error('cannot keep the paths', err);
    });
  }

  private switchTo(url: string, why: string) {
    const net = networkRecord(this.memory, this.key(), Date.now());
    net.best = url;
    if(url === this.current) {
      return;
    }
    this.log(`${why}: ${host(this.current)} -> ${host(url)}`);
    net.switched = Date.now();
    this.current = url;
    this.pendingSwitch = undefined;
    this.busySince = 0;
    this.switchers.forEach((switcher) => switcher.switchTo(url));
  }

  /**
   * The race of gate probes. Resolves whether some path carried; when none did, the network is down,
   * nothing is kept and the race runs again later.
   */
  private race(why: string) {
    if(!this.active()) {
      return Promise.resolve(false);
    }
    return this.racing ??= this.runRace(why).then((carried) => {
      this.racing = undefined;
      clearTimeout(this.raceRetryTimer);
      const rest = this.unsupportedUntil - Date.now();
      if(carried) {
        this.raceRetry = RACE_RETRY_MIN;
        if(!this.rankArmed) {
          this.scheduleRank(LAUNCH_RANK_DELAY, false);
        }
      } else if(rest > 0) {
        this.raceRetry = RACE_RETRY_MIN;
        this.raceRetryTimer = ctx.setTimeout(() => this.race('retry'), rest);
      } else {
        this.raceRetryTimer = ctx.setTimeout(() => this.race('retry'), this.raceRetry);
        this.raceRetry = Math.min(this.raceRetry * 2, RACE_RETRY_MAX);
      }
      return carried;
    });
  }

  private runRace(why: string) {
    const settings = this.settings;
    const started = Date.now();
    const net = this.memory.networks[this.key()];
    const fresh = isFresh(net, started);
    const best = fresh && net.best && !isExcluded(net, net.best, started) ? net.best : undefined;
    if(best && best !== this.current && why === 'launch') {
      // The best path of this network takes the connections at once; the race checks it.
      this.switchTo(best, 'remembered');
    }
    const plan = racePlan({
      candidates: this.candidates(),
      current: this.current,
      best,
      first: this.firstGroup(),
      excluded: (url) => isExcluded(net, url, started)
    });

    return new Promise<boolean>((resolve) => {
      const results = new Map<string, ProbeResult>();
      const launched: string[] = [];
      let winner: string, decided = false, laterLaunched = !plan.later.length, waitTimer: number;

      const decide = (url: string) => {
        if(decided) {
          return;
        }
        decided = true;
        clearTimeout(waitTimer);
        this.switchTo(url, `race (${why})`);
      };

      const launch = (urls: string[]) => {
        for(const url of urls) {
          if(launched.includes(url)) {
            continue;
          }
          launched.push(url);
          probePath(url, settings.gate_down, settings.up, settings).then((result) => {
            this.log(`gate ${host(url)}: ${describe(result)}`);
            results.set(url, result);
            onResult(url, result);
          });
        }
      };

      const launchLater = () => {
        if(!laterLaunched) {
          laterLaunched = true;
          clearTimeout(laterTimer);
          launch(plan.later);
        }
      };

      const onResult = (url: string, result: ProbeResult) => {
        const currentResult = results.get(this.current);
        if(result.outcome === 'ok' && !decided) {
          if(url === this.current) {
            decide(url);
          } else if(!winner) {
            winner = url;
            // The current path keeps its place if it passes soon after.
            if(currentResult || !launched.includes(this.current)) {
              decide(winner);
            } else {
              waitTimer = ctx.setTimeout(() => decide(winner), settings.race_stagger_ms);
            }
          }
        } else if(url === this.current && winner && !decided) {
          decide(winner);
        }

        // The first group out with no winner: the rest at once.
        const pending = launched.some((x) => !results.has(x));
        if(!pending && !winner && !laterLaunched) {
          launchLater();
          return;
        }
        if(pending || (!winner && !laterLaunched)) {
          return;
        }

        clearTimeout(laterTimer);
        resolve(this.keepRace(results));
      };

      launch(plan.now);
      const laterTimer = ctx.setTimeout(() => {
        if(!winner) {
          launchLater();
        }
      }, settings.race_stagger_ms);
    });
  }

  private keepRace(results: Map<string, ProbeResult>) {
    const all = [...results.values()];
    const carried = all.some(passed);
    if(!carried) {
      if(all.some((result) => result.outcome === 'unsupported')) {
        this.log('the server answers no probes');
        this.markUnsupported();
      } else {
        this.log('no path carried, the network is down');
      }
      return false;
    }
    const now = Date.now();
    const net = networkRecord(this.memory, this.key(), now);
    results.forEach((result, url) => recordProbe(net, url, result, now, this.settings));
    this.save();
    return true;
  }

  private scheduleRank(delay: number, force: boolean) {
    this.rankArmed = true;
    clearTimeout(this.rankTimer);
    this.rankTimer = ctx.setTimeout(() => {
      const net = this.memory.networks[this.key()];
      if(force || !net?.ranked || Date.now() - net.ranked >= this.settings.rank_min_interval_s * 1000) {
        this.rank('scheduled');
      } else {
        this.scheduleRank(this.settings.reprobe_s * 1000, true);
      }
    }, delay);
  }

  /** The ranking probes, and a switch to a path that is clearly better; then the next ranking. */
  private rank(why: string) {
    if(!this.active()) {
      this.rankArmed = false;
      return;
    }
    if(this.ranking) {
      return;
    }
    if(this.racing) {
      this.racing.then(() => this.rank(why));
      return;
    }
    clearTimeout(this.rankTimer);
    this.ranking = this.runRank(why).then((next) => {
      this.ranking = undefined;
      if(this.active()) {
        this.scheduleRank(next, true);
      } else {
        this.rankArmed = false;
      }
    });
  }

  /** Resolves when the next ranking is due, in ms. */
  private async runRank(why: string) {
    const settings = this.settings;
    const results = new Map<string, ProbeResult>();
    const probe = (urls: string[]) => Promise.all(urls.filter((url) => !results.has(url)).map(async(url) => {
      const result = await probePath(url, settings.rank_down, settings.up, settings);
      this.log(`rank ${host(url)}: ${describe(result)}`);
      results.set(url, result);
    }));

    // The server's own path always, so that a path that opens again is noticed; the other edges only
    // where they are needed (ADR 0072: an edge sees only those who need it).
    await probe([...new Set([this.server, this.current])]);
    if(rankEdgesToo(this.edgesFirst(), results.get(this.server), settings)) {
      await probe(this.candidates());
    }

    const all = [...results.values()];
    if(!all.some(passed)) {
      if(all.some((result) => result.outcome === 'unsupported')) {
        this.log('the server answers no probes');
        this.markUnsupported();
      }
      return settings.reprobe_s * 1000;
    }
    const now = Date.now();
    const net = networkRecord(this.memory, this.key(), now);
    results.forEach((result, url) => recordProbe(net, url, result, now, settings));
    net.ranked = now;

    const decision = decideRank({
      net,
      current: this.current,
      results,
      order: this.candidates(),
      now,
      settings
    });
    this.save();
    if(decision.kind === 'confirm') {
      this.log(`rank (${why}): ${host(decision.url)} is better, confirming`);
      return settings.confirm_s * 1000;
    }
    if(decision.kind === 'switch') {
      this.pendingSwitch = decision.url;
      this.switchWhenIdle(decision.url, decision.emergency);
    }
    return settings.reprobe_s * 1000;
  }

  /** A ranking's switch waits for the end of a file's transfer, BUSY_WAIT at most; an emergency does not. */
  private switchWhenIdle(url: string, emergency: boolean) {
    if(this.pendingSwitch !== url) {
      return;
    }
    const now = Date.now();
    const busy = [...this.switchers].some((switcher) => switcher.busy());
    if(emergency || !busy || (this.busySince && now - this.busySince >= BUSY_WAIT)) {
      this.switchTo(url, emergency ? 'rank, the current path failed' : 'rank');
      this.save();
      return;
    }
    this.busySince ||= now;
    ctx.setTimeout(() => this.switchWhenIdle(url, false), BUSY_RETRY);
  }
}

const plumaPaths = new PathSelector();
export default plumaPaths;
"""

# The edits, each (file, upstream's text, Pluma's). dcConfigurator.ts gets its
# own in patch() (server_ws_url_body, server_ws_paths).
PATH_EDITS = (
    (API_MANAGER,
     "import RepayRequestHandler from '@appManagers/utils/repayRequestHandler';\n",
     "import RepayRequestHandler from '@appManagers/utils/repayRequestHandler';\n" + PATHS_IMPORT),
    (API_MANAGER,
     "    this.rootScope.addEventListener('premium_toggle', (isPremium) => {\n",
     "    // pluma: the path to the server this worker chose (pathSelector.ts) takes every connection of\n"
     "    // this account when it changes: the networkers', and a key exchange's that has none yet.\n"
     "    plumaPaths.addSwitcher({\n"
     "      switchTo: (url) => {\n"
     "        const transports = new Set<TcpObfuscated>();\n"
     "        this.iterateNetworkers(({networker, transportType}) => {\n"
     "          if(transportType === 'websocket' && networker.transport) {\n"
     "            transports.add(networker.transport as TcpObfuscated);\n"
     "          }\n"
     "        });\n"
     "        const servers = this.dcConfigurator.chosenServers.websocket;\n"
     "        for(const connectionType in servers) {\n"
     "          const dcs = servers[connectionType as ConnectionType];\n"
     "          for(const dcId in dcs) {\n"
     "            dcs[dcId as any as DcId].forEach((transport) => transports.add(transport as TcpObfuscated));\n"
     "          }\n"
     "        }\n"
     "        transports.forEach((transport) => transport.changeUrl(url));\n"
     "      },\n"
     "      busy: () => {\n"
     "        let busy = false;\n"
     "        this.iterateNetworkers(({networker}) => {\n"
     "          busy ||= networker.isFileNetworker && networker.activeRequests > 0;\n"
     "        });\n"
     "        return busy;\n"
     "      },\n"
     "      refreshAppConfig: () => {\n"
     "        Promise.resolve(this.getAppConfig(true)).catch((err) => {\n"
     "          this.log.error('app config for the paths', err);\n"
     "        });\n"
     "      }\n"
     "    });\n"
     "\n"
     "    this.rootScope.addEventListener('premium_toggle', (isPremium) => {\n"),
    (API_MANAGER_METHODS,
     "import LIMIT_DEFAULTS from '@config/limitDefaults';\n",
     "import LIMIT_DEFAULTS from '@config/limitDefaults';\n" + PATHS_IMPORT),
    (API_MANAGER_METHODS,
     "  private applyAppConfig(appConfig: MTAppConfig, save?: boolean) {\n"
     "    this.appConfig = appConfig;\n",
     "  private applyAppConfig(appConfig: MTAppConfig, save?: boolean) {\n"
     "    this.appConfig = appConfig;\n"
     "    // pluma: the settings of the path probes and the client's country (pathSelector.ts).\n"
     "    plumaPaths.setAppConfig(appConfig as unknown as {[key: string]: unknown, hash?: number});\n"),
    (NETWORKER,
     "import forEachReverse from '@helpers/array/forEachReverse';\n",
     "import forEachReverse from '@helpers/array/forEachReverse';\n" + PATHS_IMPORT),
    (NETWORKER,
     "    const rejectTimeout = ctx.setTimeout(deferred.reject.bind(deferred), timeoutTime);\n"
     "\n"
     "    const onResolved = (reason: string) => {\n"
     "      clearTimeout(rejectTimeout);\n",
     "    const rejectTimeout = ctx.setTimeout(deferred.reject.bind(deferred), timeoutTime);\n"
     "    // pluma: a pong that keeps the client waiting with not a byte from the server may be a path\n"
     "    // that froze: the paths are probed (pathSelector.ts).\n"
     "    const suspectTimeout = this.isFileNetworker ? undefined : ctx.setTimeout(() => {\n"
     "      if(this.lastResponseTime < startTime) {\n"
     "        plumaPaths.suspect();\n"
     "      }\n"
     "    }, plumaPaths.suspectAfter());\n"
     "\n"
     "    const onResolved = (reason: string) => {\n"
     "      clearTimeout(rejectTimeout);\n"
     "      clearTimeout(suspectTimeout);\n"),
    (NETWORKER,
     "    const onTimeout = () => {\n"
     "      clearTimeout(rejectTimeout);\n",
     "    const onTimeout = () => {\n"
     "      clearTimeout(rejectTimeout);\n"
     "      clearTimeout(suspectTimeout);\n"),
    (NETWORKER_FACTORY,
     "import {getEnvironment} from '@environment/utils';\n",
     "import {getEnvironment} from '@environment/utils';\n" + PATHS_IMPORT),
    (NETWORKER_FACTORY,
     "  public forceReconnectTimeout() {\n"
     "    for(const networker of this.networkers) {\n",
     "  public forceReconnectTimeout() {\n"
     "    // pluma: the browser came online, or the user asked to reconnect: the paths are probed again\n"
     "    // (pathSelector.ts).\n"
     "    plumaPaths.networkChanged();\n"
     "    for(const networker of this.networkers) {\n"),
)

# What the probes and the switches rely on: the WebSocket class tweb's
# transport picks (pathSelector.ts picks it the same way), its abridged
# transport over obfuscated2 and the classes' methods the probe calls, the
# live change of a transport's URL, the networkers' fields the switch reads,
# and the two callers of forceReconnectTimeout (online, the reconnect link).
PATH_RELIES_ON = (
    (DC_CONFIGURATOR,
     "    if(import.meta.env.VITE_MTPROTO_SW || !import.meta.env.VITE_SAFARI_PROXY_WEBSOCKET) {\n"
     "      oooohLetMeLive = Socket;\n"
     "    } else {\n"
     "      oooohLetMeLive = (getEnvironment().IS_SAFARI && IS_WEB_WORKER && typeof(SocketProxied) !== 'undefined') /* || true */ ? SocketProxied : Socket;\n"
     "    }\n"
     "\n"
     "    return new TcpObfuscated(oooohLetMeLive, dcId, chosenServer, logSuffix, retryTimeout);\n"),
    (DC_CONFIGURATOR, "  public chosenServers: Servers = {} as any;\n"),
    ("src/lib/mtproto/transports/tcpObfuscated.ts", "  private codec = abridgedPacketCodec;\n"),
    ("src/lib/mtproto/transports/tcpObfuscated.ts",
     "  public changeUrl(url: string) {\n"
     "    if(this.url === url) {\n"
     "      return;\n"
     "    }\n"
     "\n"
     "    this.url = url;\n"
     "    this.forceReconnect();\n"
     "  }\n"),
    ("src/lib/mtproto/transports/obfuscation.ts", "  public async init(codec: Codec) {\n"),
    ("src/lib/mtproto/transports/obfuscation.ts", "  public encode(payload: Uint8Array) {\n"),
    ("src/lib/mtproto/transports/obfuscation.ts",
     "  public decode(payload: Uint8Array) {\n    return this.process(payload, 'decrypt');\n  }\n"),
    ("src/lib/mtproto/transports/abridged.ts", "  public encodePacket(data: Uint8Array) {\n"),
    ("src/lib/mtproto/transports/transport.ts", "  new(dcId: number, url: string, logSuffix: string): MTConnection;\n"),
    ("src/lib/mtproto/transports/websocket.ts", "    this.ws = new WebSocket(this.url, 'binary');\n"),
    (NETWORKER, "  private lastResponseTime = 0;\n"),
    (NETWORKER, "    this.lastResponseTime = Date.now();\n"),
    (NETWORKER, "  public isFileNetworker: boolean;\n"),
    (NETWORKER, "  public activeRequests = 0;\n"),
    (NETWORKER, "    const startTime = this.lastPingStartTime = Date.now();\n"),
    ("src/lib/apiManagerProxy.ts",
     "    window.addEventListener('online', () => {\n"
     "      rootScope.managers.networkerFactory.forceReconnectTimeout();\n"),
    ("src/components/connectionStatus.ts", "() => this.managers.networkerFactory.forceReconnectTimeout());\n"),
)

# The callers of the selector: one each, where the edits put them.
PATH_CALLS = {
    "plumaPaths.url(": {DC_CONFIGURATOR: 1},
    "plumaPaths.addSwitcher(": {API_MANAGER: 1},
    "plumaPaths.setAppConfig(": {API_MANAGER_METHODS: 1},
    "plumaPaths.suspect(": {NETWORKER: 1},
    "plumaPaths.suspectAfter(": {NETWORKER: 1},
    "plumaPaths.networkChanged(": {NETWORKER_FACTORY: 1},
}
# Log calls of the selector name hosts, outcomes and times, never the bytes of
# a probe.
_PATH_LOG_CALL = re.compile(r"\bthis\.log(?:\.error)?\(([^\n]*)\);")
_PATH_LOG_SECRET = re.compile(r"\b(?:nonce|pad|data|packet|buffer|encoded|init|body)\b")


def paths(tree):
    for rel, text in PATH_RELIES_ON:
        tree.expect(rel, text)
    for rel in (PATH_CHOICE, PATH_SELECTOR):
        if (tree.root / rel).exists():
            raise PatchError(f"{rel}: upstream has a file of that name now; review it")
    for rel, old, new in PATH_EDITS:
        tree.replace(rel, old, new)
    tree.write(PATH_CHOICE, PATH_CHOICE_TS)
    tree.write(PATH_SELECTOR, PATH_SELECTOR_TS)


def verify_paths(sources):
    for rel, text in ((PATH_CHOICE, PATH_CHOICE_TS), (PATH_SELECTOR, PATH_SELECTOR_TS)):
        if sources.get(rel) != text:
            raise PatchError(f"{rel}: not the choice of paths of ci/patch.py")
    for rel, old, new in PATH_EDITS:
        if sources[rel].count(new) != 1 or old in sources[rel].replace(new, ""):
            raise PatchError(f"{rel}: the edit of the paths to the server is not there")
    code = {rel: _COMMENT.sub("", text) for rel, text in sources.items() if "plumaPaths." in text}
    for call, where in PATH_CALLS.items():
        for rel in sorted(set(code) | set(where)):
            found = code.get(rel, "").count(call)
            if found != where.get(rel, 0):
                raise PatchError(f"{rel}: {found} calls {call}…), expected {where.get(rel, 0)}")
    for m in _PATH_LOG_CALL.finditer(PATH_SELECTOR_TS):
        if _PATH_LOG_SECRET.search(m.group(1)):
            raise PatchError(f"{PATH_SELECTOR}: a log line names {_PATH_LOG_SECRET.search(m.group(1)).group()!r}")


# --- what was left of Telegram's palette and English (task 118 of the server) ----
#
# Places outside calls that still drew Telegram's blues and greys, and screens
# whose strings were English literals, not the language pack's: the audit of
# task 118 of the server (2026-11-21). The rest of the client takes its
# colours from the theme (THEME_COLORS) and its strings from lang.ts, which
# the server's language pack overrides (langPack.ts getLangPackAndApply).

# The dark theme's accent: links on a toast and on a caption of the media
# viewer, which are always dark, and the paid messages' Undo on a toast.
_NIGHT_ACCENT = _NIGHT["primary-color"].upper()
_ACCENT_RGB = ", ".join(str(int(_NIGHT_ACCENT[i:i + 2], 16)) for i in (1, 3, 5))
_STORY_GRADIENT = "linear-gradient(225deg, var(--avatar-color-story-unread-from), var(--avatar-color-story-unread-to))"
_BLUE = {key: new for key, _, new in IDENTITY_COLORS["blue"]}

# (file, upstream's, Pluma's)
PALETTE_EDITS = (
    # A link on a toast (base.scss .toast a): Telegram's light blue.
    ("src/scss/base.scss",
     "  a {\n    color: #60a5e9!important;\n    cursor: pointer;\n  }\n",
     f"  a {{\n    color: {_NIGHT_ACCENT}!important; // pluma: the dark theme's accent, as a toast is dark\n"
     "    cursor: pointer;\n  }\n"),
    # A link in a caption of the media viewer.
    ("src/components/mediaViewer/mediaViewer.scss",
     "    --link-color: #60a5e9 !important;\n",
     f"    --link-color: {_NIGHT_ACCENT} !important; // pluma: the dark theme's accent, as the viewer is dark\n"),
    # The icon of the stories' feature popups (stealth mode, quality): the
    # story ring's gradient, which rebrand makes sage.
    ("src/components/featureDetailsIconSticker.module.scss",
     "    background: linear-gradient(225deg, #34C76F, #3DA1FD);\n",
     f"    background: {_STORY_GRADIENT}; // pluma: the story ring's\n"),
    # Who sees a story: Everyone is blue, the blue identity's gradient, sage
    # (IDENTITY_COLORS); the other audiences keep their colours, as the other
    # identities do.
    ("src/scss/base.scss",
     "  &-public {\n    --gradient-colors: #50ABFF, #007AFF;\n  }\n",
     f"  &-public {{\n    --gradient-colors: {_BLUE['avatar top']}, {_BLUE['avatar bottom']}; // pluma: the blue identity's\n"
     "  }\n"),
    # Undo of a paid reaction and of a paid message whose price changed.
    ("src/scss/partials/_reactions.scss",
     "    color: #8EDEFF;\n",
     f"    color: {_NIGHT_ACCENT}; // pluma: the dark theme's accent, on a dark toast\n"),
    ("src/components/chat/priceChangedInterceptor/priceChangedTooltip.module.scss",
     "  color: rgb(142, 222, 255);\n\n  @include hover-global(rgba(142, 222, 255, 0.075), background-color, false);\n",
     f"  // pluma: the dark theme's accent, on a dark toast\n  color: rgb({_ACCENT_RGB});\n\n"
     f"  @include hover-global(rgba({_ACCENT_RGB}, 0.075), background-color, false);\n"),
    # The border of a search field of the light theme: the theme's border.
    ("src/scss/base.scss",
     "  --input-search-border-color: #dfe1e5;\n",
     "  --input-search-border-color: " + dict((k, new) for k, _, new in THEME_COLORS["day"])["border-color"]
     + "; // pluma: the theme's border\n"),
)
# Telegram's colours the edits above take away, gone from every source: a
# CSS colour, a number or an rgb() triple.
TELEGRAM_PALETTE_LEFT = ("60a5e9", "8edeff", "50abff", "34c76f", "3da1fd")
_TELEGRAM_PALETTE_LEFT = re.compile(r"(?<![0-9A-Fa-f])(?:" + "|".join(TELEGRAM_PALETTE_LEFT) + r")(?![0-9A-Fa-f])"
                                    r"|rgba?\(142, 222, 255\b", re.IGNORECASE)


def palette(tree):
    for rel, old, new in PALETTE_EDITS:
        tree.replace(rel, old, new)


def verify_palette(sources):
    for rel, old, new in PALETTE_EDITS:
        if sources[rel].count(new) != 1 or old in sources[rel]:
            raise PatchError(f"{rel}: Telegram's colour is back where Pluma's palette was put")
    for rel, text in sources.items():
        m = _TELEGRAM_PALETTE_LEFT.search(text)
        if m:
            raise PatchError(f"{rel}: Telegram's colour {m.group()!r} is still there")


# --- the Premium gradient ------------------------------------------------------
#
# Every user has Premium (ADR 0041 of the server) and its screens are still
# there: the Premium popup with its list of features, the bars of the doubled
# limits, the limit popups, the star at the top. Telegram draws them with its
# blue, purple and pink gradient; Pluma's is sage, from the palette above (the
# owner's decision of 2026-11-21, task 118 of the server).
#
# Pluma's Premium gradient, in the order of Telegram's (blue, purple, pink):
# the soft sage (the blue identity's avatar top), the accent and the dark sage
# (the blue identity's name, the night wallpaper's). The sage follows
# Telegram's hues as on the other clients: the cool end soft, the warm end
# deep, so blue, purple and pink are Desktop's premiumButtonBg1 to 3. White
# stays legible on each, as on Telegram's.
PREMIUM_GRADIENT = ("#7FA082", "#5B7A5E", "#4F6E52")
# Telegram's colours of that gradient, as upstream writes them, and Pluma's
# in their place.
_PREMIUM_STOPS = {"6b93ff": 0, "6c93ff": 0, "976fff": 1, "e46ace": 2, "df69d1": 2}
_PREMIUM_STOP = re.compile(r"#(" + "|".join(_PREMIUM_STOPS) + r")\b", re.IGNORECASE)


def premium_shades(n):
    """n colours evenly spaced along Pluma's Premium gradient (by the
    distance between its colours, so that each step changes as much), from
    its first stop to its last, the soft sage to the deep: Telegram steps its
    lists of the Premium screens through its hues, Pluma through the shades
    of its gradient, a cool hue soft and a warm one deep."""
    stops = [tuple(int(c[i:i + 2], 16) for i in (1, 3, 5)) for c in PREMIUM_GRADIENT]
    lengths = [sum((b - a) ** 2 for a, b in zip(s, e)) ** .5 for s, e in zip(stops, stops[1:])]
    out = []
    for i in range(n):
        d = sum(lengths) * i / (n - 1)
        k = 0
        while k < len(lengths) - 1 and d > lengths[k]:
            d -= lengths[k]
            k += 1
        f = d / lengths[k]
        out.append("#" + "".join(f"{round(a + (b - a) * f):02X}" for a, b in zip(stops[k], stops[k + 1])))
    return out


def _premium_line(line, comment=" // pluma: Pluma's Premium gradient"):
    new = _PREMIUM_STOP.sub(lambda m: PREMIUM_GRADIENT[_PREMIUM_STOPS[m.group(1).lower()]], line)
    return new[:-1] + comment + "\n" if comment else new


PREMIUM_FEATURES = "src/components/premium/featuresConfig.ts"
LIMIT_PIN = "public/assets/img/accounts-limit-pin-shape.svg"
# The lines of Telegram's gradient: the Premium variables, which the popup's
# header, the Premium row's icon, the boosts' and stars' badges read
# (rowIconBackground.ts 172-173, _premium.scss 296, _stars.scss 148, 290,
# _rightSidebar.scss 561, _selector.scss 408); the bars of the limits
# (limit.ts, limitLineTsx.tsx) and their hints; the accounts limit's popup
# and its pin; the gift's button. (file, upstream's line)
_PREMIUM_LINES = (
    ("src/scss/base.scss",
     "  --premium-gradient: linear-gradient(52.62deg, #6B93FF 12.22%, #976FFF 50.25%, #E46ACE 98.83%);\n"),
    ("src/scss/partials/_limitLine.scss",
     "      background: linear-gradient(calc(73.4deg * var(--reflect)), #6C93FF -7.21%, #976FFF 114.57%, "
     "#DF69D1 241.52%);\n"),
    ("src/scss/partials/_limitLine.scss",
     "      background: linear-gradient(calc(84.4deg * var(--reflect)),#6c93ff -4.85%,#976fff 51.72%,"
     "#df69d1 110.7%);\n"),
    ("src/scss/partials/_limitLine.scss",
     "    --limit-background: linear-gradient(calc(84.4deg * var(--reflect)), #6C93FF -4.85%, #976FFF 51.72%, "
     "#DF69D1 110.7%);\n"),
    ("src/components/limitLineTsx.module.scss",
     "  --limit-background: linear-gradient(calc(84.4deg * var(--reflect)), #6C93FF -4.85%, #976FFF 51.72%, "
     "#DF69D1 110.7%);\n"),
    ("src/scss/partials/popups/_accountsLimit.scss",
     "    background: linear-gradient(calc(84.4deg * var(--reflect)), #6C93FF -4.85%, #976FFF 51.72%, "
     "#DF69D1 110.7%);\n"),
    ("src/scss/partials/popups/_giftPremium.scss",
     "    background: linear-gradient(88.39deg, #6C93FF -2.56%, #976FFF 51.27%, #DF69D1 107.39%) !important;\n"),
)
# The pin of the accounts limit (sidebarLeft/accountsLimitPopupContent.tsx),
# an SVG the page loads: its gradient's stops.
_LIMIT_PIN_STOPS = ('<stop stop-color="#6C93FF"/>\n<stop offset="0.489583" stop-color="#976FFF"/>\n'
                    '<stop offset="1" stop-color="#DF69D1"/>\n')

# Telegram's steps of hues in the lists of the Premium popup: the features'
# icons (promoSlide.tsx 130, PREMIUM_FEATURES_COLORS), the icons of the
# stories' features (upgradedStoriesFeature.tsx, iconColor) and the bars of
# the doubled limits (limitsList.tsx 36, backgroundColor), in their order.
# The features run from orange to green, so their shades run from the deep
# sage to the soft; the other two from blue to orange, from the soft to the
# deep.
_FEATURE_COLORS = ("#ef6922", "#e95a2c", "#e74e33", "#e3433c", "#db374b", "#cb3e6d", "#bc4395", "#ab4ac4",
                   "#9b4fed", "#8958ff", "#676bff", "#5b79ff", "#4492ff", "#429bd5", "#41a6a5", "#3eb26d",
                   "#3dbd4a")
_STORY_ICON_COLORS = ("#0079FE", "#7889FE", "#A45FE6", "#C355AE", "#E85D43", "#F1822A", "#E6AC19")
_LIMIT_COLORS = ("#5B9FFF", "#7889FE", "#9376FF", "#AB63F2", "#C456AE", "#CE569A", "#DA5786", "#DB496F",
                 "#E85D43", "#F1822A")


def _feature_colors_ts(colors):
    return ("export const PREMIUM_FEATURES_COLORS: string[] = [\n"
            + ",\n".join(f"  '{c}'" for c in colors) + "\n];\n")


# (file, upstream's, Pluma's)
PREMIUM_EDITS = (
    *((rel, line, _premium_line(line)) for rel, line in _PREMIUM_LINES),
    ("src/scss/base.scss", "  --premium-color: #9275ff;\n",
     f"  --premium-color: {PREMIUM_GRADIENT[1]}; // pluma: the middle of Pluma's Premium gradient\n"),
    # The dot of the slide shown in the popup's carousel.
    ("src/scss/partials/popups/_premium.scss",
     "      &.active {\n        background-color: #8F77FF;\n",
     "      &.active {\n        background-color: var(--premium-color); // pluma: Pluma's Premium colour\n"),
    (LIMIT_PIN, _LIMIT_PIN_STOPS, _premium_line(_LIMIT_PIN_STOPS, comment=None)),
    (PREMIUM_FEATURES, _feature_colors_ts(_FEATURE_COLORS),
     "// pluma: the shades of Pluma's Premium gradient, in place of Telegram's hues\n"
     + _feature_colors_ts(premium_shades(len(_FEATURE_COLORS))[::-1])),
)
# The lists of features inside their objects: (head, key, Telegram's colours).
PREMIUM_FEATURE_LISTS = (
    ("const stories: PremiumPromoFeature = {\n", "iconColor", _STORY_ICON_COLORS),
    ("const doubleLimits: PremiumPromoFeature = {\n", "backgroundColor", _LIMIT_COLORS),
)
# Telegram's colours of Premium, gone from every source and from the pin. Its
# purple and pink are also the gradient of a live stream's badge in the video
# player (_ckin.scss .controls-live), which is not a Premium screen: the
# audit of task 118 left live streams (RTMP) out as unreachable, and the
# badge keeps them.
TELEGRAM_PREMIUM_COLORS = ("6b93ff", "6c93ff", "df69d1", "9275ff", "8f77ff")
TELEGRAM_PREMIUM_SHARED = ("976fff", "e46ace")
PREMIUM_SHARED_KEEP = {"src/scss/partials/_ckin.scss": 1}
_TELEGRAM_PREMIUM = re.compile(r"(?<![0-9A-Fa-f])(?:" + "|".join(TELEGRAM_PREMIUM_COLORS) + r")(?![0-9A-Fa-f])",
                               re.IGNORECASE)
_TELEGRAM_PREMIUM_SHARED = re.compile(r"(?<![0-9A-Fa-f])(?:" + "|".join(TELEGRAM_PREMIUM_SHARED) +
                                      r")(?![0-9A-Fa-f])", re.IGNORECASE)


def premium_gradient(tree):
    for rel, old, new in PREMIUM_EDITS:
        tree.replace(rel, old, new)
    for head, key, colors in PREMIUM_FEATURE_LISTS:
        tree.replace_within(PREMIUM_FEATURES, head, "\n};\n",
                            [(f"{key}: '{old}'", f"{key}: '{new}'", 1)
                             for old, new in zip(colors, premium_shades(len(colors)))])


def verify_premium_gradient(tree, sources):
    texts = dict(sources, **{LIMIT_PIN: tree.read(LIMIT_PIN)})
    for rel, old, new in PREMIUM_EDITS:
        if texts[rel].count(new) != 1 or old in texts[rel]:
            raise PatchError(f"{rel}: Telegram's Premium gradient is back where Pluma's was put")
    features = texts[PREMIUM_FEATURES]
    for head, key, colors in PREMIUM_FEATURE_LISTS:
        start = features.find(head)
        body = features[start:features.find("\n};\n", start)] if start >= 0 else ""
        if [c.upper() for c in re.findall(rf"\b{key}: '(#[0-9A-Fa-f]{{6}})'", body)] != premium_shades(len(colors)):
            raise PatchError(f"{PREMIUM_FEATURES}: the {key} of {head.strip()} are not the shades of Pluma's "
                             "Premium gradient")
    for rel, text in texts.items():
        m = _TELEGRAM_PREMIUM.search(text)
        if not m and len(_TELEGRAM_PREMIUM_SHARED.findall(text)) != 2 * PREMIUM_SHARED_KEEP.get(rel, 0):
            m = _TELEGRAM_PREMIUM_SHARED.search(text)
        if m:
            raise PatchError(f"{rel}: Telegram's Premium colour {m.group()!r} is still there")


# Strings that upstream writes in English on the screen, never translated:
# each takes a key of the language pack instead. A key of upstream where its
# words are the same; otherwise a Pluma key of lang.ts (PLUMA_STRINGS), which
# the server's language pack translates (pkg/langpack, own.json and
# patchkeys.json of webk). (file, upstream's, Pluma's)
SEND_NOW = "src/components/popups/sendNow.ts"
MEDIA_PLAYER = "src/lib/mediaPlayer/index.ts"
BROWSER = "src/components/browser.tsx"
GENERAL_SETTINGS = "src/components/sidebarLeft/tabs/generalSettings.tsx"
NEW_GROUP = "src/components/sidebarLeft/tabs/newGroup.tsx"
STRING_EDITS = (
    # Scheduled messages, Send Now of a message's menu and of the selection
    # (chat/contextMenu.ts, chat/selection.ts): the confirmation.
    (SEND_NOW,
     "    title: `Send Message${mids.length > 1 ? 's' : ''} Now`,\n"
     "    description: mids.length > 1 ? 'Send ' + mids.length + ' messages now?' : 'Send message now?',\n",
     "    // pluma: the language pack's strings, not English\n"
     "    titleLangKey: 'MessageScheduleSend',\n"
     "    descriptionLangKey: mids.length > 1 ? 'Pluma.Scheduled.SendNow.Many' : 'Pluma.Scheduled.SendNow.One',\n"
     "    descriptionLangArgs: [mids.length],\n"),
    # The full-screen button of the video player: its tooltip, the words of
    # a call's full-screen button.
    (MEDIA_PLAYER, "import {i18n} from '@lib/langPack';\n", "import I18n, {i18n} from '@lib/langPack';\n"),
    (MEDIA_PLAYER, "      fullScreenButton.setAttribute('title', 'Full Screen');\n",
     "      fullScreenButton.setAttribute('title', I18n.format('Call.Fullscreen.Enter', true)); // pluma\n"),
    (MEDIA_PLAYER, "      fullScreenButton.setAttribute('title', 'Exit Full Screen');\n",
     "      fullScreenButton.setAttribute('title', I18n.format('Call.Fullscreen.Exit', true)); // pluma\n"),
    # The browser of mini apps: the tab of the apps' catalog, and the tab of
    # an Instant View page without a title.
    (BROWSER, "      title: 'Open App',\n", "      title: I18n.format('MiniApps.OpenApp', true), // pluma\n"),
    (BROWSER, "          return /* webPage().site_name ||  */'Instant View';\n",
     "          return /* webPage().site_name ||  */I18n.format('Pluma.InstantView', true); // pluma\n"),
    # Settings, General: the tooltip of the default accent.
    (GENERAL_SETTINGS, '          title="Default"\n',
     "          title={I18n.format('CallSettings.DeviceDefault', true)}\n"),
    # A new group with a location: the errors of the location, and the
    # address in the app's language, not always in English.
    (NEW_GROUP, "      uri += '&accept-language=en';\n",
     "      // pluma: the address in the app's language\n"
     "      uri += '&accept-language=' + encodeURIComponent(I18n.getLastRequestedLangCode() || 'en');\n"),
    (NEW_GROUP,
     "        groupLocationInputField.setValueSilently('Location permission denied. Please retry later.');\n"
     "      } else {\n"
     "        groupLocationInputField.setValueSilently('An error has occurred. Please retry later.');\n",
     "        groupLocationInputField.setValueSilently(I18n.format('Pluma.Location.PermissionDenied', true));\n"
     "      } else {\n"
     "        groupLocationInputField.setValueSilently(I18n.format('Error.AnError', true));\n"),
)
# What the edits rely on: the files import I18n, and the keys of upstream
# they take are there with the words they had (lang.ts).
STRING_RELIES_ON = (
    (BROWSER, "import I18n, {i18n} from '@lib/langPack';\n"),
    (GENERAL_SETTINGS, "import I18n from '@lib/langPack';\n"),
    (NEW_GROUP, "import I18n, {i18n} from '@lib/langPack';\n"),
    ("src/lang.ts", "  'MessageScheduleSend': 'Send Now',\n"),
    ("src/lang.ts", "  'Call.Fullscreen.Enter': 'Enter full screen',\n"),
    ("src/lang.ts", "  'Call.Fullscreen.Exit': 'Exit full screen',\n"),
    ("src/lang.ts", "  'MiniApps.OpenApp': 'Open App',\n"),
    ("src/lang.ts", "  'CallSettings.DeviceDefault': 'Default',\n"),
    ("src/lang.ts", "  'Error.AnError': 'An error occurred. Please try again later.',\n"),
)
# The English of Pluma's keys, after the upstream key each follows in
# lang.ts: (anchor, lines).
# The server's language pack serves Pluma's own keys as plain strings, never
# plural ones (pkg/langpack own.json), so a key with a count is plain here
# too: Pluma.Scheduled.SendNow.Many is only asked for two messages or more.
PLUMA_STRINGS = (
    ("  'MessageScheduleSend': 'Send Now',\n",
     "  'Pluma.Scheduled.SendNow.One': 'Send message now?',\n"
     "  'Pluma.Scheduled.SendNow.Many': 'Send %d messages now?',\n"),
    ("  'WebPage.InstantView': 'INSTANT VIEW',\n",
     "  'Pluma.InstantView': 'Instant View',\n"),
    ("  'AttachLocation': 'Location',\n",
     "  'Pluma.Location.PermissionDenied': 'Location permission denied. Please retry later.',\n"),
)
# The English left on these screens: none of it may come back.
_ENGLISH_LEFT = (
    (SEND_NOW, re.compile(r"Send Message|messages now\?|message now\?")),
    (MEDIA_PLAYER, re.compile(r"'(?:Exit )?Full Screen'")),
    (BROWSER, re.compile(r"'Open App'|'Instant View'")),
    (GENERAL_SETTINGS, re.compile(r'title="Default"')),
    (NEW_GROUP, re.compile(r"accept-language=en|Please retry later")),
)


def strings(tree):
    for rel, text in STRING_RELIES_ON:
        tree.expect(rel, text)
    for rel, old, new in STRING_EDITS:
        tree.replace(rel, old, new)
    for anchor, lines in PLUMA_STRINGS:
        tree.replace("src/lang.ts", anchor, anchor + lines)


def verify_strings(sources):
    for rel, old, new in STRING_EDITS:
        if sources[rel].count(new) != 1 or old in sources[rel]:
            raise PatchError(f"{rel}: a string of the screen is English again, not the language pack's")
    for rel, english in _ENGLISH_LEFT:
        m = english.search(sources[rel])
        if m:
            raise PatchError(f"{rel}: {m.group()!r} is English on the screen, not the language pack's")
    lang = sources["src/lang.ts"]
    for anchor, lines in PLUMA_STRINGS:
        if lang.count(anchor + lines) != 1:
            raise PatchError(f"src/lang.ts: {lines.strip()[:60]!r} is not there once")


# --- "@all" in groups ----------------------------------------------------------
# Task 119 of the server (ADR 0076): "@all" in a group or a supergroup mentions
# every member. The server marks it with a plain messageEntityMention and
# mentions everyone, so the counter, the jump to the mention and the
# notification through a muted chat need nothing here. The client gets what
# Telegram has no place for: the right in chatBannedRights (bit 31,
# mention_all: set, only admins may), the marker of a client that knows it
# (bit 30, mention_all_known: the server takes bit 31 only then, so an older
# build editing other rights does not reset it), the first row of the mention
# suggestions, a toggle on the Permissions screen, the text of the server's
# refusal, and "@all" that opens nothing when clicked.
MENTION_ALL_RIGHTS = "src/lib/appManagers/utils/chats/hasRights.ts"
MENTION_ALL_PERMISSIONS = "src/components/sidebarRight/tabs/groupPermissions/sharedPermissions.ts"
MENTION_ALL_EDIT_CHAT = "src/components/sidebarRight/tabs/editChat.tsx"
MENTION_ALL_HELPER = "src/components/chat/mentionsHelper.ts"
MENTION_ALL_RICH_TEXT = "src/lib/richTextProcessor/wrapRichText.ts"
MENTION_ALL_IM = "src/lib/appImManager.ts"
MENTION_ALL_INPUT = "src/components/chat/input.ts"
MENTION_ALL_SERIALIZER = "src/lib/mtproto/tl_utils.ts"
MENTION_ALL_ADMIN_LOG = "src/components/sidebarRight/tabs/adminRecentActions/participantRightsMap.ts"
# The two fields of the server's chatBannedRights#9f120418 after Telegram's
# last one (tools/tllayergen/schema/pluma.tl of the server).
MENTION_ALL_SCHEMA_OLD = ('{"name":"manage_linked_peers","type":"flags.28?true"},{"name":"until_date","type":"int"}],'
                          '"type":"ChatBannedRights"}')
MENTION_ALL_SCHEMA_NEW = ('{"name":"manage_linked_peers","type":"flags.28?true"},'
                          '{"name":"mention_all_known","type":"flags.30?true"},'
                          '{"name":"mention_all","type":"flags.31?true"},{"name":"until_date","type":"int"}],'
                          '"type":"ChatBannedRights"}')
# The marker, set where every TL object is written: every chatBannedRights the
# client sends carries it, whichever screen or action built the rights (a
# cleared exception too, which must clear the bit).
MENTION_ALL_MARKER = (
    "    // pluma: every chatBannedRights this client sends says it knows mention_all, a right Pluma added to\n"
    "    // Telegram's: the server takes that bit only then, and keeps it from a client that does not (ADR 0076)\n"
    "    if(predicate === 'chatBannedRights') {\n"
    "      obj = obj.pFlags ? {...obj, pFlags: {...obj.pFlags, mention_all_known: true}} : {...obj, mention_all_known: true};\n"
    "    }\n\n")
MENTION_ALL_RIGHT = (
    "    // pluma: \"@all\", a right Pluma added to Telegram's (ADR 0076 of the server), in groups only. An admin may,\n"
    "    // a member while neither the group nor the member's own restrictions forbid it: the two add up, as edit_rank's\n"
    "    case 'mention_all': {\n"
    "      if(chat._ === 'community' || (chat as Chat.channel).pFlags.broadcast || (chat as Chat.channel).pFlags.monoforum) {\n"
    "        return false;\n"
    "      }\n\n"
    "      return isAdmin || (!myFlags[action] && !(chat as Chat.channel).default_banned_rights?.pFlags[action]);\n"
    "    }\n\n")
MENTION_ALL_TOGGLE = (
    "      // pluma: \"@all\" (ADR 0076 of the server), a right of groups only\n"
    "      (chat._ === 'chat' || (chat.pFlags.megagroup && !chat.pFlags.monoforum)) &&\n"
    "        {flags: ['mention_all'], text: 'Pluma.MentionAll.Right', exceptionText: 'Pluma.MentionAll.Exception'},\n")
MENTION_ALL_SELECT = (
    "        // pluma: the row of \"@all\" stands for no one: its text alone goes into the field\n"
    "        if((target as HTMLElement).dataset.mentionAll) {\n"
    "          chatInput.insertAtCaret(MENTION_ALL + ' ', undefined, true);\n"
    "          return;\n"
    "        }\n\n")
MENTION_ALL_ROW = (
    "      // pluma: \"@all\" first, where the user may mention everyone (ADR 0076 of the server)\n"
    "      const mentionAll = await this.getMentionAllRow(managers, peerId, trimmed);\n"
    "      if(!middleware()) return;\n"
    "      this.render(mentionAll ? [mentionAll, ...out] : out, middleware);\n"
    "      if(mentionAll) (this.list.firstElementChild as HTMLElement).dataset.mentionAll = '1';\n"
    "    });\n\n"
    "    return true;\n"
    "  }\n\n"
    "  /**\n"
    "   * pluma: the row of \"@all\" (ADR 0076 of the server) while the query may still become it, in a group or a\n"
    "   * supergroup: not a channel, its direct messages or the comments of a post (in the thread of the copy of a post\n"
    "   * or replying to one, which contextMenu.ts tells by the copy's forward header), for whoever may mention everyone\n"
    "   * there, and in a supergroup of no more members than the server mentions (pluma_mention_all_max_members of the\n"
    "   * app config, which a server without \"@all\" does not send)\n"
    "   */\n"
    "  private async getMentionAllRow(managers: AppManagers, peerId: PeerId, query: string) {\n"
    "    if(!peerId || !peerId.isAnyChat() || !MENTION_ALL.startsWith(query.toLowerCase())) return;\n"
    "    const chatId = peerId.toChatId();\n"
    "    const chat = await managers.appChatsManager.getChat(chatId) as Chat.chat | Chat.channel;\n"
    "    const isGroup = chat?._ === 'chat' || (chat?._ === 'channel' && chat.pFlags.megagroup && !chat.pFlags.monoforum);\n"
    "    if(!isGroup || !hasRights(chat, 'mention_all')) return;\n\n"
    "    const appConfig = await managers.apiManager.getAppConfig() as MTAppConfig & {pluma_mention_all_max_members?: number};\n"
    "    const max = appConfig.pluma_mention_all_max_members;\n"
    "    if(typeof max !== 'number') return;\n\n"
    "    if(chat._ === 'channel') {\n"
    "      const full = await managers.appProfileManager.getChatFull(chatId) as ChatFull.channelFull;\n"
    "      const count = full?.participants_count ?? chat.participants_count;\n"
    "      if(count && count > max) return;\n\n"
    "      const {chat: {threadId}, replyToMsgId, replyToPeerId} = this.chatInput;\n"
    "      for(const mid of [threadId, (!replyToPeerId || replyToPeerId === peerId) && replyToMsgId]) {\n"
    "        if(!mid) continue;\n"
    "        const message = await managers.appMessagesManager.getMessageByPeer(peerId, mid) as Message.message;\n"
    "        if(message?.fwd_from?.channel_post && message.fwd_from.saved_from_msg_id) return;\n"
    "        // a reply to a comment is a comment: the top of its thread is the post's copy\n"
    "        const header = message?.reply_to;\n"
    "        const topMid = header?._ === 'messageReplyHeader' && !header.reply_to_peer_id && (header.reply_to_top_id || header.reply_to_msg_id);\n"
    "        const top = topMid ? await managers.appMessagesManager.getMessageByPeer(peerId, topMid) as Message.message : undefined;\n"
    "        if(top?.fwd_from?.channel_post && top.fwd_from.saved_from_msg_id) return;\n"
    "      }\n"
    "    }\n\n"
    "    return {peerId, name: I18n.format('Pluma.MentionAll.Title', true), description: MENTION_ALL};\n"
    "  }\n"
    "}\n")
MENTION_ALL_EDITS = (
    # A message that starts with "@all " asks no inline bot.
    (MENTION_ALL_INPUT,
     "      if(inlineMatch && !(allowGuestChat && this.knownGuestBots.has(inlineMatch[1].toLowerCase()))) {\n",
     "      if(inlineMatch && inlineMatch[1].toLowerCase() !== 'all' && // pluma: \"@all\" is no bot (ADR 0076 of the server)\n"
     "        !(allowGuestChat && this.knownGuestBots.has(inlineMatch[1].toLowerCase()))) {\n"),
    ("src/lib/mtproto/schema.ts", MENTION_ALL_SCHEMA_OLD, MENTION_ALL_SCHEMA_NEW),
    ("src/global.d.ts",
     "    | 'VOICE_MESSAGES_FORBIDDEN'\n",
     "    | 'VOICE_MESSAGES_FORBIDDEN'\n"
     "    | 'CHAT_SEND_MENTION_ALL_FORBIDDEN' // pluma: \"@all\" where only admins may (ADR 0076 of the server)\n"),
    (MENTION_ALL_SERIALIZER,
     "    this.storeBody(obj, constructorData, field + '[' + predicate + ']');\n",
     MENTION_ALL_MARKER + "    this.storeBody(obj, constructorData, field + '[' + predicate + ']');\n"),
    (MENTION_ALL_RIGHTS, "    // case 'view_statistics': {\n", MENTION_ALL_RIGHT + "    // case 'view_statistics': {\n"),
    (MENTION_ALL_PERMISSIONS,
     "      {flags: ['pin_messages'], text: 'UserRestrictionsPinMessages', exceptionText: 'UserRestrictionsNoPinMessages'},\n",
     "      {flags: ['pin_messages'], text: 'UserRestrictionsPinMessages', exceptionText: 'UserRestrictionsNoPinMessages'},\n"
     + MENTION_ALL_TOGGLE),
    # The changes of a group's rights in its recent actions.
    (MENTION_ALL_ADMIN_LOG,
     "  manage_linked_peers: null\n};\n",
     "  manage_linked_peers: null,\n"
     "  // pluma: \"@all\" (ADR 0076 of the server); the marker is never kept\n"
     "  mention_all: 'Pluma.MentionAll.Right',\n"
     "  mention_all_known: null\n"
     "};\n"),
    # The count of the group's permissions on its edit screen ("N/M").
    (MENTION_ALL_EDIT_CHAT,
     "  'pin_messages',\n  'change_info'\n] as const satisfies readonly ChatRights[];\n",
     "  'pin_messages',\n  'mention_all', // pluma: \"@all\" (ADR 0076 of the server)\n  'change_info'\n"
     "] as const satisfies readonly ChatRights[];\n"),
    (MENTION_ALL_HELPER,
     "import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';\n",
     "import {bindManagersToSession} from '@lib/accounts/bindManagersToAccount';\n"
     "import hasRights from '@appManagers/utils/chats/hasRights';\n"
     "import {Chat, ChatFull, Message} from '@layer';\n"
     "import I18n from '@lib/langPack';\n\n"
     "// pluma: the text that mentions every member of a group (ADR 0076 of the server)\n"
     "const MENTION_ALL = '@all';\n"),
    (MENTION_ALL_HELPER,
     "    chatInput: ChatInput,\n"
     "    private managers: AppManagers\n"
     "  ) {\n"
     "    super(\n"
     "      appendTo,\n"
     "      controller,\n"
     "      'mentions-helper',\n"
     "      (target) => {\n",
     "    private chatInput: ChatInput,\n"
     "    private managers: AppManagers\n"
     "  ) {\n"
     "    super(\n"
     "      appendTo,\n"
     "      controller,\n"
     "      'mentions-helper',\n"
     "      (target) => {\n"
     + MENTION_ALL_SELECT),
    (MENTION_ALL_HELPER,
     "      const out = (await Promise.all(p)).filter(Boolean);\n"
     "      if(!middleware()) return;\n"
     "      this.render(out, middleware);\n"
     "    });\n\n"
     "    return true;\n"
     "  }\n"
     "}\n",
     "      const out = (await Promise.all(p)).filter(Boolean);\n"
     + MENTION_ALL_ROW),
    # "@all" is drawn as a mention, but leads to no username: there is no "all".
    (MENTION_ALL_RICH_TEXT,
     "          element = wrapTelegramUrlToAnchor('t.me/' + username);\n"
     "          element.className = 'mention';\n",
     "          element = wrapTelegramUrlToAnchor('t.me/' + username);\n"
     "          // pluma: \"@all\" mentions every member of a group and names no one (ADR 0076 of the server)\n"
     "          if(username.toLowerCase() === 'all') element = document.createElement('a');\n"
     "          element.className = 'mention';\n"),
    # The server's refusal of "@all": of a message sent, and of an edit.
    (MENTION_ALL_IM,
     "    rootScope.addEventListener('message_error', ({peerId, error}) => {\n",
     "    rootScope.addEventListener('message_error', ({peerId, error}) => {\n"
     "      // pluma: \"@all\" where only admins may mention everyone (ADR 0076 of the server)\n"
     "      if(error.type === 'CHAT_SEND_MENTION_ALL_FORBIDDEN') {\n"
     "        toastNew({langPackKey: 'Pluma.MentionAll.Forbidden'});\n"
     "      }\n\n"),
    (MENTION_ALL_INPUT,
     "      } catch{\n"
     "        if(isCurrent()) toastNew({langPackKey: 'Error.AnError'});\n"
     "        return;\n"
     "      }\n",
     "      } catch(err) {\n"
     "        // pluma: \"@all\" where only admins may mention everyone (ADR 0076 of the server)\n"
     "        const forbidden = (err as ApiError)?.type === 'CHAT_SEND_MENTION_ALL_FORBIDDEN';\n"
     "        if(isCurrent()) toastNew({langPackKey: forbidden ? 'Pluma.MentionAll.Forbidden' : 'Error.AnError'});\n"
     "        return;\n"
     "      }\n"),
    # The English of the strings; the server's language pack has the rest
    # (pkg/langpack own.json, webk).
    ("src/lang.ts",
     "  'UserRestrictionsPinMessages': 'Pin Messages',\n",
     "  'UserRestrictionsPinMessages': 'Pin Messages',\n"
     "  'Pluma.MentionAll.Title': 'Mention everyone',\n"
     "  'Pluma.MentionAll.Right': 'Mention Everyone (@all)',\n"
     "  'Pluma.MentionAll.Exception': 'no @all',\n"
     "  'Pluma.MentionAll.Forbidden': 'Only admins can mention everyone in this group.',\n"),
)
# What the edits rely on: the layer's fields of chatBannedRights end with
# manage_linked_peers (the bits 30 and 31 are free), the serializer sets the
# bit of a 'true' field it finds in pFlags, the Permissions screen builds the
# rights it sends from its fields, hasRights is the gate of every right, the
# field's helper replaces the query with what it inserts, toastNew and ApiError
# are at hand where the refusal is shown, and a mention with no username is
# still drawn as one.
MENTION_ALL_RELIES_ON = (
    ("src/layer.d.ts", "      manage_linked_peers?: true,\n    }>,\n    until_date: number\n  };\n}\n\n/**\n"
                       " * @link https://core.telegram.org/type/InputWallPaper\n"),
    (MENTION_ALL_SERIALIZER,
     "        if(condType[1] === 'true' ? pFlags?.[param.name] : obj[param.name] !== undefined) {\n"),
    (MENTION_ALL_SERIALIZER, "  public storeObject(obj: any, type: string, field?: string) {\n"),
    (MENTION_ALL_PERMISSIONS,
     "    v = v.filter(Boolean);\n\n\n    const map: {[action in ChatRights]?: PermissionsCheckboxFieldsField} = {};\n"),
    (MENTION_ALL_PERMISSIONS, "      info.checked = hasRights(chat, mainFlag, rights);\n"),
    (MENTION_ALL_PERMISSIONS, "    const IGNORE_FLAGS: Set<ChatRights> = new Set([\n      'send_media'\n    ]);\n"),
    (MENTION_ALL_EDIT_CHAT, "      return count + +hasRights(chat(), flag, chat().default_banned_rights);\n"),
    (MENTION_ALL_INPUT, "  public insertAtCaret(insertText: string, insertEntity?: MessageEntity, isHelper = true, replaceText?: string) {\n"),
    (MENTION_ALL_INPUT, "  public replyToMsgId: MessageSendingParams['replyToMsgId'];\n"),
    (MENTION_ALL_INPUT, "  public replyToPeerId: MessageSendingParams['replyToPeerId'];\n"),
    (MENTION_ALL_INPUT, "import {toast, toastNew} from '@components/toast';\n"),
    (MENTION_ALL_IM, "import {hideToast, toast, toastNew} from '@components/toast';\n"),
    ("src/components/chat/autocompleteHelper.ts", "  protected list: HTMLElement;\n"),
    ("src/global.d.ts", "  type ApiError = {\n    type: ErrorType,\n"),
)
# The keys of the strings and their English, as the server's own.json has them.
MENTION_ALL_STRINGS = {
    "Pluma.MentionAll.Title": "Mention everyone",
    "Pluma.MentionAll.Right": "Mention Everyone (@all)",
    "Pluma.MentionAll.Exception": "no @all",
    "Pluma.MentionAll.Forbidden": "Only admins can mention everyone in this group.",
}


def mention_all(tree):
    for rel, text in MENTION_ALL_RELIES_ON:
        tree.expect(rel, text)
    tree.replace_within("src/layer.d.ts", "export namespace ChatBannedRights {\n", "\n}\n", (
        ("      manage_linked_peers?: true,\n",
         "      manage_linked_peers?: true,\n"
         "      mention_all_known?: true, // pluma: ADR 0076 of the server\n"
         "      mention_all?: true, // pluma: ADR 0076 of the server\n", 1),))
    for rel, old, new in MENTION_ALL_EDITS:
        tree.replace(rel, old, new)


def verify_mention_all(sources):
    for rel, old, new in MENTION_ALL_EDITS:
        if sources[rel].count(new) != 1:
            raise PatchError(f"{rel}: the edit of \"@all\" is not there once")
        if old not in new and old in sources[rel]:
            raise PatchError(f"{rel}: upstream's text the \"@all\" edit replaces is still there")
    # The fields of the right: once in the schema, once in the type.
    schema = sources["src/lib/mtproto/schema.ts"]
    for field in ('{"name":"mention_all_known","type":"flags.30?true"}', '{"name":"mention_all","type":"flags.31?true"}'):
        if schema.count(field) != 1:
            raise PatchError(f"schema.ts: {field} is not in chatBannedRights once")
    rights_type = sources["src/layer.d.ts"].split("export namespace ChatBannedRights {\n", 1)[-1].split("\n}\n", 1)[0]
    if "      mention_all_known?: true," not in rights_type or "      mention_all?: true," not in rights_type:
        raise PatchError("layer.d.ts: chatBannedRights has no mention_all and mention_all_known")
    # Only the serializer sets the marker: a screen that set it would read as
    # a right in the comparison of what changed.
    # The schema, the type and the recent actions name it, as no change.
    named = (MENTION_ALL_SERIALIZER, MENTION_ALL_ADMIN_LOG, "src/layer.d.ts", "src/lib/mtproto/schema.ts")
    for rel, text in sources.items():
        if rel not in named and re.search(r"\bmention_all_known\b", text):
            raise PatchError(f"{rel}: sets mention_all_known, which only the serializer may")
    if sources[MENTION_ALL_SERIALIZER].count("mention_all_known: true") != 2:
        raise PatchError(f"{MENTION_ALL_SERIALIZER}: the marker of \"@all\" is not on every chatBannedRights sent")
    # The right is asked through hasRights, and its case comes before the
    # function's last answer, which would allow it.
    rights = sources[MENTION_ALL_RIGHTS]
    case = rights.find("    case 'mention_all': {\n")
    if case < 0 or case > rights.rfind("  return true;\n}"):
        raise PatchError(f"{MENTION_ALL_RIGHTS}: hasRights does not answer for mention_all")
    # The row: one, first, inserting the text with no user.
    helper = sources[MENTION_ALL_HELPER]
    if helper.count("[mentionAll, ...out]") != 1 or "mentionUser(" in helper.split("dataset.mentionAll)", 1)[1].split("return;", 1)[0]:
        raise PatchError(f"{MENTION_ALL_HELPER}: the row of \"@all\" is not first, or picks a user")
    lang = sources["src/lang.ts"]
    for key, english in MENTION_ALL_STRINGS.items():
        if lang.count(f"  '{key}': '{english}',\n") != 1:
            raise PatchError(f"src/lang.ts: {key} is not there once with its English")


# --- Music ---------------------------------------------------------------------
# The Music section (task 128 of the server repository, ADR 0077 section 11):
# its sources are files of music/web, which go to MUSIC_DIR as they are, and
# its texts are keys of music/strings.json, the table of the five clients,
# which go into lang.ts in English; the server's language pack has the other
# languages (pkg/langpack own.json and patchkeys.json, webk). The build's
# typecheck compiles the catalog with the rest (pnpm run typecheck: tsc over
# every source, as tsconfig.json names no "include" or "files"). ci/music.py
# keeps any address but Pluma's out of it and out of the texts.
MUSIC_DIR = "src/components/plumaMusic"
MUSIC_READERS = {".ts": "ts", ".tsx": "ts", ".scss": "scss"}
MUSIC_BUNDLED = ("en",)
MUSIC_LANG = "src/lang.ts"
MUSIC_LANG_ANCHOR = "\n  'Apply': 'Apply'\n};\n"
MUSIC_LANG_HEAD = "  // pluma: the Music section (ADR 0077 of the server)\n"
MUSIC_TSCONFIG = "tsconfig.json"


def music_sources():
    """The catalog and the client's strings, checked (ci/music.py)."""
    try:
        return (music_catalog.catalog_files("web", MUSIC_READERS),
                music_catalog.strings("webk", MUSIC_BUNDLED))
    except music_catalog.CatalogError as e:
        raise PatchError(str(e)) from None


def music_lang_entry(key, english):
    escaped = english.replace("\\", "\\\\").replace("'", "\\'")
    return f"  '{key}': '{escaped}',\n"


def jsonc(text):
    """JSON with comments and trailing commas, as tsconfig.json is."""
    out, i, quoted = [], 0, False
    while i < len(text):
        c = text[i]
        if quoted:
            # In a string: an escape is two characters, a quote ends it.
            step = 2 if c == "\\" else 1
            out.append(text[i:i + step])
            i += step
            quoted = c != '"'
            continue
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise PatchError("tsconfig.json: an unterminated comment")
            i = end + 2
            continue
        quoted = c == '"'
        out.append(c)
        i += 1
    return json.loads(re.sub(r",(\s*[}\]])", r"\1", "".join(out)))


def verify_music_typecheck(tree):
    """tsc of the build reads every file of the catalog."""
    try:
        conf = jsonc(tree.read(MUSIC_TSCONFIG))
    except ValueError as e:
        raise PatchError(f"{MUSIC_TSCONFIG}: {e}") from None
    for key in ("include", "files"):
        if key in conf:
            raise PatchError(f"{MUSIC_TSCONFIG}: names {key!r}; the typecheck may leave {MUSIC_DIR} out")
    if (conf.get("compilerOptions") or {}).get("noEmit") is not True:
        raise PatchError(f"{MUSIC_TSCONFIG}: the typecheck emits; upstream changed it")
    probe = f"{MUSIC_DIR}/index.ts"
    for pattern in conf.get("exclude", []):
        pattern = pattern.rstrip("/")
        if (probe == pattern or probe.startswith(pattern + "/") or fnmatch.fnmatchcase(probe, pattern)
                or fnmatch.fnmatchcase(probe, pattern + "/*") or fnmatch.fnmatchcase(probe, pattern + "/**")):
            raise PatchError(f"{MUSIC_TSCONFIG}: excludes {MUSIC_DIR} ({pattern!r})")


def music(tree):
    files, entries = music_sources()
    base = tree.root / MUSIC_DIR
    if base.exists() and any(p.is_file() for p in base.rglob("*")):
        raise PatchError(f"{MUSIC_DIR}: already there; upstream has a directory of that name")
    for rel, text in files:
        (base / rel).parent.mkdir(parents=True, exist_ok=True)
        tree.write(f"{MUSIC_DIR}/{rel}", text)
    for key, _ in entries:
        tree.expect(MUSIC_LANG, f"  '{key}': ", 0)
    if entries:
        tree.replace(MUSIC_LANG, MUSIC_LANG_ANCHOR,
                     "\n" + MUSIC_LANG_HEAD + "".join(music_lang_entry(key, text["en"]) for key, text in entries)
                     + MUSIC_LANG_ANCHOR)


def verify_music(tree, sources):
    files, entries = music_sources()
    base = tree.root / MUSIC_DIR
    present = sorted(p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file()) if base.is_dir() else []
    if present != [rel for rel, _ in files]:
        raise PatchError(f"{MUSIC_DIR}: holds {present}, the catalog {[rel for rel, _ in files]}")
    keys = music_catalog.table_keys()
    for rel, text in files:
        found = tree.read(f"{MUSIC_DIR}/{rel}")
        if found != text:
            raise PatchError(f"{MUSIC_DIR}/{rel}: not the file of music/web")
        try:
            music_catalog.check_file(f"{MUSIC_DIR}/{rel}", found, music_catalog.reader_of(rel, MUSIC_READERS), keys)
        except music_catalog.CatalogError as e:
            raise PatchError(str(e)) from None
    lang = sources[MUSIC_LANG]
    for key, text in entries:
        if lang.count(f"  '{key}': ") != 1 or music_lang_entry(key, text["en"]) not in lang:
            raise PatchError(f"{MUSIC_LANG}: {key} is not there once with its English")
    verify_music_typecheck(tree)


# --- The Music section's schema --------------------------------------------------
# Task 143 of the server repository (ADR 0077, sections 6 and 8). The section has
# constructors and methods of its own, which no layer of Telegram has:
# music/pluma_own.tl is the server's file of them (tools/tllayergen/schema), kept
# here as it is. The edits (lines of the pinned tweb):
# - schema.ts, which the serializer and the deserializer read (tl_utils.ts), gets
#   the lines as upstream's src/scripts/format_schema.js writes them, and layer.d.ts
#   their types as its generate_mtproto_types.js does; ci/patch_test.py runs that
#   generator and compares. The layer stays Telegram's.
# - networker.ts sends initConnection from one place, wrapApiCall (419-446), for
#   every worker, account, datacenter and kind of connection (client, upload,
#   download, a temporary key's own), and each networker starts with its connection
#   not inited (192, 423): every run says its params anew. The edit of the HTTPS CDN
#   above has them, getMusicInitParams of music/web/schema.ts among them:
#   MUSIC_CAPABILITY, or nothing while it is 0, a build that cannot show the
#   section's media.
# - Between runs tweb keeps no history, only the chats with their last messages
#   (dialogs.ts 1208, 283-318), and a hidden message is kept as an unsupported one.
#   loadState.ts compares the capability the state was kept with, and when it is
#   another one it drops the kept chats, which are then loaded from the server: the
#   same steps as upstream's own for a build before 677 (218-223). The state's
#   key starts with 0, what every build before the section knew.
# How the section's media are drawn is among the edits of the chats below
# (MUSIC_CHAT_EDITS).
MUSIC_SCHEMA = music_catalog.ROOT / "music" / "pluma_own.tl"
MUSIC_SCHEMA_TS = f"{MUSIC_DIR}/schema.ts"
MUSIC_CAPABILITY = re.compile(r"(?m)^export const MUSIC_CAPABILITY: number = (\d+);$")
SCHEMA_TS = "src/lib/mtproto/schema.ts"
LAYER_TS = "src/layer.d.ts"
LOAD_STATE = "src/lib/appManagers/utils/state/loadState.ts"
STATE_TS = "src/config/state.ts"
MUSIC_LINE = re.compile(r"([\w.]+)#([0-9a-f]{8})((?: \w+:[\w.<>?#]+)*) = ([\w.<>]+);")
MUSIC_SCHEMA_EDITS = (
    (NETWORKER,
     "import Schema from '@lib/mtproto/schema';\n",
     "import Schema from '@lib/mtproto/schema';\n"
     "import {getMusicInitParams} from '@components/plumaMusic/schema'; // pluma\n"),
    (STATE_TS,
     "export type State = {\n",
     "export type State = {\n"
     "  // pluma: the version of the Music section's schema the state was kept with (loadState.ts)\n"
     "  plumaMusicSchema: number,\n"),
    (STATE_TS,
     "export const STATE_INIT: State = {\n",
     "export const STATE_INIT: State = {\n"
     "  plumaMusicSchema: 0, // pluma: of a build before the Music section\n"),
    (LOAD_STATE,
     "import AppStorage from '@lib/storage';\n",
     "import AppStorage from '@lib/storage';\n"
     "import {MUSIC_CAPABILITY} from '@components/plumaMusic/schema'; // pluma\n"),
    (LOAD_STATE,
     "    if(compareVersion(writer.state.version, STATE_VERSION) !== 0) {\n",
     "    // pluma: another version of the Music section's schema than the one the chats were kept with: the last\n"
     "    // message of a chat may be one the server hid from that build, so the chats are loaded anew, once\n"
     "    if(writer.state.plumaMusicSchema !== MUSIC_CAPABILITY) {\n"
     "      writer.resetStorages.set('dialogs', []);\n"
     "      writer.push('allDialogsLoaded', copy(STATE_INIT.allDialogsLoaded));\n"
     "      writer.push('pinnedOrders', copy(STATE_INIT.pinnedOrders));\n"
     "      writer.push('plumaMusicSchema', MUSIC_CAPABILITY);\n"
     "    }\n\n"
     "    if(compareVersion(writer.state.version, STATE_VERSION) !== 0) {\n"),
)
# What the section relies on in upstream: how a media it does not know is drawn,
# and the last message of a chat as it is kept.
MUSIC_SCHEMA_USES = (
    ("src/components/chat/bubbles.ts",
     "          context.mediaRequiresMessageDiv = true;\n"
     "          messageDiv.replaceChildren(i18n(UNSUPPORTED_LANG_PACK_KEY));\n"),
    ("src/components/wrappers/messageForReply.ts",
     "          addPart(UNSUPPORTED_LANG_PACK_KEY);\n          options.text = '';\n"),
    ("src/lib/storages/dialogs.ts", "        this.appMessagesManager.saveMessages([dialog.topMessage]);\n"),
    (NETWORKER, "    if(!this.connectionInited) { // this will call once for each new session\n"),
)
_TL_TYPES = {"#": "number", "int": "number", "long": "string | number", "string": "string", "Bool": "boolean"}


def music_schema_lines(text=None):
    """(constructors, methods) of music/pluma_own.tl, each a list of
    (name, id, [(field, type)], result)."""
    out = ([], [])
    methods = False
    for line in (MUSIC_SCHEMA.read_text(encoding="utf-8") if text is None else text).splitlines():
        if line in ("---types---", "---functions---"):
            methods = line == "---functions---"
        elif line and not line.startswith("//"):
            m = MUSIC_LINE.fullmatch(line)
            if not m:
                raise PatchError(f"music/pluma_own.tl: cannot read {line[:80]!r}")
            out[methods].append((m.group(1), int(m.group(2), 16),
                                 [tuple(f.split(":", 1)) for f in m.group(3).split()], m.group(4)))
    if not out[0] or not out[1]:
        raise PatchError("music/pluma_own.tl: not constructors and then methods")
    return out


def music_schema_json(kind, lines):
    """The lines as schema.ts has them: compact JSON, the ids as signed numbers."""
    return "".join("," + json.dumps({"id": number - (1 << 32) if number >= 1 << 31 else number, kind: name,
                                     "params": [{"name": n, "type": t} for n, t in fields], "type": result},
                                    separators=(",", ":"))
                   for name, number, fields, result in lines)


def _ts_name(name, capital):
    """A TL name as generate_mtproto_types.js writes it (camelizeName)."""
    if "." in name and capital:
        name = name[0].upper() + name[1:]
    return re.sub(r"\..", lambda m: m.group(0)[1].upper(), name)


def _ts_type(kind):
    """A TL type as generate_mtproto_types.js writes it (processParamType)."""
    kind = kind.partition("?")[2] or kind
    if kind.startswith("Vector<"):
        return f"Array<{_ts_type(kind[7:-1])}>"
    if kind in _TL_TYPES:
        return _TL_TYPES[kind]
    if not re.fullmatch(r"(?:[a-z]\w*\.)?[A-Z]\w*", kind):
        raise PatchError(f"music/pluma_own.tl: no TypeScript type for {kind!r}")
    return _ts_name(kind, True)


def _ts_fields(fields, indent, flags):
    """The fields of a constructor, whose true ones go to pFlags (flags), or
    of a method."""
    out, true = [], []
    for name, kind in fields:
        optional = "?" if "?" in kind or name == "flags" else ""
        if flags and kind.endswith("?true"):
            if not true:
                out.append(true)
            true.append(f"{indent}  {name}?: true")
        else:
            out.append(f"{indent}{name}{optional}: {'boolean' if kind.endswith('?true') else _ts_type(kind)}")
    return [f"{indent}pFlags: Partial<{{\n" + "".join(f"{f},\n" for f in x) + f"{indent}}}>" if x is true else x for x in out]


def _ts_constructor(name, fields):
    lines = [f"    _: '{name}'", *_ts_fields(fields, "    ", True)]
    return f"  export type {_ts_name(name, False)} = {{\n" + ",\n".join(lines) + "\n  };"


def music_layer(text):
    """layer.d.ts with the section's types: its own, and its constructors in
    the types of Telegram they join."""
    constructors, methods = music_schema_lines()
    types = {}
    for name, _, fields, result in constructors:
        types.setdefault(result, []).append((name, fields))
    own = []
    for result, found in types.items():
        ts = _ts_name(result, True)
        union = " | ".join(f"{ts}.{_ts_name(name, False)}" for name, _ in found)
        bodies = "\n\n".join(_ts_constructor(name, fields) for name, fields in found)
        head = re.search(rf"(?m)^export type {ts} = [^;\n]*(?=;$)", text)
        if not head:
            own.append(f"/** pluma: the Music section, music/pluma_own.tl of pluma-web */\nexport type {ts} = {union};\n\n"
                       f"export namespace {ts} {{\n{bodies}\n}}\n\n")
            continue
        if "Pluma" in ts:
            raise PatchError(f"{LAYER_TS}: upstream has the type {ts}")
        text = f"{text[:head.end()]} | {union}{text[head.end():]}"
        start = text.find(f"\nexport namespace {ts} {{\n", head.end())
        end = text.find("\n}\n", start)
        if start < 0 or end < 0:
            raise PatchError(f"{LAYER_TS}: no namespace {ts}")
        text = f"{text[:end]}\n\n{bodies}{text[end:]}"
    requests = []
    for name, _, fields, _ in methods:
        requests.append(f"export type {_ts_name(name, True)} = {{\n" + ",\n".join(_ts_fields(fields, "  ", False)) + "\n};\n\n")
    # The two maps, before which the types go and at whose end the names do.
    for interface, before, entries in (
        ("ConstructorDeclMap", own,
         [f"  '{name}': {_ts_name(result, True)}.{_ts_name(name, False)},\n" for name, _, _, result in constructors]),
        ("MethodDeclMap", requests,
         [f"  '{name}': {{req: {_ts_name(name, True)}, res: {_ts_type(result)}}},\n" for name, _, _, result in methods]),
    ):
        head = f"export interface {interface} {{\n"
        if text.count(head) != 1:
            raise PatchError(f"{LAYER_TS}: {text.count(head)} interfaces {interface}, expected 1")
        start = text.index(head)
        end = text.index("\n}\n", start) + 1
        text = text[:start] + "".join(before) + text[start:end] + "".join(entries) + text[end:]
    return text


def schema_json(text):
    """(start, end, the schema) of the default export of schema.ts."""
    found = re.search(r"(?m)^export default (\{.+\})(?= as )", text)
    if not found:
        raise PatchError(f"{SCHEMA_TS}: no schema; upstream changed the file")
    return found.start(1), found.end(1), json.loads(found.group(1))


def music_capability(text):
    """The version of the capability the catalog declares; 0 is none."""
    found = MUSIC_CAPABILITY.findall(text)
    if len(found) != 1:
        raise PatchError(f"{MUSIC_SCHEMA_TS}: {len(found)} definitions of MUSIC_CAPABILITY")
    version = int(found[0])
    known = [int(v) for v in re.findall(r"(?m)^// capability: music (\d+)$", MUSIC_SCHEMA.read_text(encoding="utf-8"))]
    if version > max(known, default=0):
        raise PatchError(f"{MUSIC_SCHEMA_TS}: MUSIC_CAPABILITY {version}, music/pluma_own.tl has {known}")
    return version


def music_schema(tree):
    constructors, methods = music_schema_lines()
    text = tree.read(SCHEMA_TS)
    start, end, schema = schema_json(text)
    taken = {x["id"] % (1 << 32) for part in ("MTProto", "API") for kind in ("constructors", "methods")
             for x in schema[part][kind]}
    names = {x[key] for part in ("MTProto", "API") for kind, key in (("constructors", "predicate"), ("methods", "method"))
             for x in schema[part][kind]}
    for name, number, _, _ in constructors + methods:
        if name in names or number in taken:
            raise PatchError(f"{SCHEMA_TS}: upstream has {name} or its id {number:08x}")
    api = text.index('"API":{"constructors":[', start)
    functions = text.index('],"methods":[', api)
    close = text.index(']},"layer":', functions)
    text = (text[:functions] + music_schema_json("predicate", constructors) + text[functions:close]
            + music_schema_json("method", methods) + text[close:])
    tree.write(SCHEMA_TS, text)
    tree.write(LAYER_TS, music_layer(tree.read(LAYER_TS)))
    for rel, use in MUSIC_SCHEMA_USES:
        tree.expect(rel, use)
    for rel, old, new in MUSIC_SCHEMA_EDITS:
        tree.replace(rel, old, new)


def verify_music_schema(sources):
    constructors, methods = music_schema_lines()
    _, _, schema = schema_json(sources[SCHEMA_TS])
    for kind, key, lines in (("constructors", "predicate", constructors), ("methods", "method", methods)):
        found = [(x[key], x["id"] % (1 << 32), [(p["name"], p["type"]) for p in x["params"]], x["type"])
                 for x in schema["API"][kind] if re.search("(?i)pluma", x[key])]
        if found != lines:
            raise PatchError(f"{SCHEMA_TS}: the {kind} of the Music section are not those of music/pluma_own.tl")
        ids = [x["id"] for x in schema["API"][kind]]
        if len(set(ids)) != len(ids):
            raise PatchError(f"{SCHEMA_TS}: two {kind} of one id")
    for name, _, _, result in constructors:
        if sources[LAYER_TS].count(f"\n  '{name}': {_ts_name(result, True)}.{_ts_name(name, False)},\n") != 1:
            raise PatchError(f"{LAYER_TS}: {name} is not there once")
    for name, _, _, _ in methods:
        if sources[LAYER_TS].count(f"\n  '{name}': {{req: ") != 1:
            raise PatchError(f"{LAYER_TS}: {name} is not there once")
    for rel, old, new in MUSIC_SCHEMA_EDITS:
        if sources[rel].count(new) != 1 or sources[rel].count(old) != new.count(old):
            raise PatchError(f"{rel}: the schema of the Music section, {new.strip().splitlines()[-1].strip()!r}, is not there")
    for rel, use in MUSIC_SCHEMA_USES:
        if sources[rel].count(use) != 1:
            raise PatchError(f"{rel}: {use.strip()!r} is not there; the Music section's media rely on it")
    music_capability(sources[MUSIC_SCHEMA_TS])
    # One initConnection, with the capability in its params; the param in the catalog alone.
    sent = {rel: n for rel, text in sources.items() if (n := text.count("storeMethod('initConnection'"))}
    if sent != {NETWORKER: 1} or sources[NETWORKER].count("...getMusicInitParams()]},\n") != 1:
        raise PatchError(f"{NETWORKER}: initConnection is sent from {sent or 'nowhere'}, "
                         "expected here once with the Music section's capability")
    said = {rel: n for rel, text in sources.items() if (n := text.count("key: 'pluma_music'"))}
    if said != {MUSIC_SCHEMA_TS: 1}:
        raise PatchError(f"pluma_music is said in {said or 'no file'}, expected {MUSIC_SCHEMA_TS} once")


# --- The Music section in the app -------------------------------------------------
# How upstream's own files take the section in (tasks 144-148 of the server
# repository, ADR 0077 sections 10 and 11; lines of the pinned tweb):
# - its methods are a manager of the worker beside the others (createManagers.ts,
#   manager.ts), which tells the tabs of a change of the library by an event;
# - a document of a track has a reference of a few hours: its context asks the
#   section for the track anew (references.ts 319-433, FILE_REFERENCE_EXPIRED);
# - the section opens from the main menu and, while the strip of folders is on,
#   from an icon there under the menu's; both only where isMusicShown (schema.ts)
#   says so. Web K has no tab bar, so Contacts stay where they are, in the menu;
# - a track plays in upstream's player as a local message. The bar over a chat
#   opens the section's player from one, and has a button to send it on. Listening to it is reported by the section's own method and not by
#   messages.reportMusicListen, which knows no such document;
# - on a computer its sections stand in the left column and its pages where the chats
#   open (the owner's decision): that is its own styles (music.module.scss) over the
#   tabs of upstream's column. The chat under them is as good as closed (appImManager.ts):
#   one opened from anywhere, the same one too, closes the section, and until then no key
#   and no dragged file reaches it.
MUSIC_SECTION_EDITS = (
    # before anything else: the ticket of a sign-in leaves the address at once
    ("src/index.ts",
     "import '@helpers/dom/previewRaf';\n",
     "import '@helpers/dom/previewRaf';\n"
     "import '@components/plumaMusic/signInReturn'; // pluma\n"),
    ("src/lib/appManagers/createManagers.ts",
     "import AppSavedMusicManager from '@appManagers/appSavedMusicManager';\n",
     "import AppSavedMusicManager from '@appManagers/appSavedMusicManager';\n"
     "import AppPlumaMusicManager from '@components/plumaMusic/manager'; // pluma\n"),
    ("src/lib/appManagers/createManagers.ts",
     "    appSavedMusicManager: new AppSavedMusicManager,\n",
     "    appSavedMusicManager: new AppSavedMusicManager,\n"
     "    appPlumaMusicManager: new AppPlumaMusicManager, // pluma\n"),
    ("src/lib/appManagers/manager.ts",
     "import type AppSavedMusicManager from '@appManagers/appSavedMusicManager';\n",
     "import type AppSavedMusicManager from '@appManagers/appSavedMusicManager';\n"
     "import type AppPlumaMusicManager from '@components/plumaMusic/manager'; // pluma\n"),
    ("src/lib/appManagers/manager.ts",
     "  protected appSavedMusicManager: AppSavedMusicManager;\n",
     "  protected appSavedMusicManager: AppSavedMusicManager;\n"
     "  protected appPlumaMusicManager: AppPlumaMusicManager; // pluma\n"),
    ("src/lib/rootScope.ts",
     "  'saved_music_update': {peerId: PeerId},\n",
     "  'saved_music_update': {peerId: PeerId},\n"
     "  'pluma_music_library': void, // pluma: the library of the Music section changed, here or on another device\n"),
    ("src/lib/storages/references.ts",
     "  ReferenceContext.referenceContextSavedMusic |\n",
     "  ReferenceContext.referenceContextSavedMusic |\n"
     "  ReferenceContext.referenceContextPlumaTrack | // pluma\n"),
    ("src/lib/storages/references.ts",
     "  /** The media of a rich draft: a topic's, or a monoforum thread's, under `threadId` */\n",
     "  /** pluma: a track of the Music section, whose document plumaMusic.getTrackFile gives */\n"
     "  export type referenceContextPlumaTrack = {\n"
     "    type: 'plumaTrack',\n"
     "    trackId: string | number,\n"
     "    /** its video, which plumaMusic.getTrackClip gives */\n"
     "    isClip?: boolean\n"
     "  };\n\n"
     "  /** The media of a rich draft: a topic's, or a monoforum thread's, under `threadId` */\n"),
    ("src/lib/storages/references.ts",
     "      case 'draft':\n",
     "      case 'plumaTrack': // pluma\n"
     "        return context.isClip ?\n"
     "          this.appPlumaMusicManager.getTrackClip(context.trackId) :\n"
     "          this.appPlumaMusicManager.getTrackFile(context.trackId);\n\n"
     "      case 'draft':\n"),
    (STATE_TS,
     "  plumaMusicSchema: number,\n",
     "  plumaMusicSchema: number,\n"
     "  // pluma: what was searched for in the Music section, the last first\n"
     "  plumaMusicSearches: string[],\n"
     "  // pluma: whether the section's player goes on with a radio after the queue\n"
     "  plumaMusicAutoplay: boolean,\n"),
    (STATE_TS,
     "  plumaMusicSchema: 0, // pluma: of a build before the Music section\n",
     "  plumaMusicSchema: 0, // pluma: of a build before the Music section\n"
     "  plumaMusicSearches: [], // pluma\n"
     "  plumaMusicAutoplay: true, // pluma\n"),
    ("src/components/sidebarLeft/index.ts",
     "import {AppContactsTab} from '@components/solidJsTabs/tabs';\n",
     "import {AppContactsTab} from '@components/solidJsTabs/tabs';\n"
     "import {AppPlumaMusicTab, isMusicShown, MusicPage, openMusicTab, openReturned} from '@components/plumaMusic'; // pluma\n"),
    ("src/components/sidebarLeft/index.ts",
     "        }, 0);\n"
     "      },\n"
     "      separator: true\n"
     "    }, btnArchive, {\n",
     "        }, 0);\n"
     "      },\n"
     "      separator: true\n"
     "    }, {\n"
     "      // pluma: the Music section (ADR 0077 of the server)\n"
     "      icon: 'note',\n"
     "      text: 'Pluma.Music.Title',\n"
     "      onClick: () => this.openMusic(),\n"
     "      verify: async() => isMusicShown(await apiManagerProxy.getAppConfig())\n"
     "    }, btnArchive, {\n"),
    ("src/components/sidebarLeft/index.ts",
     "    this.initSidebarResize();\n    appDialogsManager.onSomeDrawerToggle = () => {\n",
     "    this.initSidebarResize();\n"
     "    openReturned(this, () => this.openMusic()); // pluma: back from the sign-in to another music service\n"
     "    appDialogsManager.onSomeDrawerToggle = () => {\n"),
    ("src/components/sidebarLeft/index.ts",
     "  public openArchiveTab() {\n",
     "  // pluma: the Music section; pressed again under its own pages it goes back to its first screen\n"
     "  public async openMusic(page?: MusicPage) {\n"
     "    if(!this.getTab(AppPlumaMusicTab)) this.closeEverythingInside() && await pause(200);\n"
     "    await openMusicTab(this, page);\n"
     "  }\n\n"
     "  public openArchiveTab() {\n"),
    ("src/components/sidebarLeft/foldersSidebarContent/index.tsx",
     "import {getFolderTitle} from '@components/sidebarLeft/foldersSidebarContent/utils';\n",
     "import {getFolderTitle} from '@components/sidebarLeft/foldersSidebarContent/utils';\n"
     "import {isMusicShown} from '@components/plumaMusic/schema'; // pluma\n"
     "import {useAppConfig} from '@stores/appState'; // pluma\n"),
    ("src/components/sidebarLeft/foldersSidebarContent/index.tsx",
     "      <div class=\"folders-sidebar__scrollable-position\">\n",
     "      {/* pluma: the Music section, always one press away (ADR 0077 of the server) */}\n"
     "      <Show when={isMusicShown(useAppConfig())}>\n"
     "        <FolderItem\n"
     "          class=\"folders-sidebar__menu-button\"\n"
     "          icon=\"note\"\n"
     "          aria-label={I18n.format('Pluma.Music.Title', true)}\n"
     "          onClick={() => appSidebarLeft.openMusic()}\n"
     "        />\n"
     "      </Show>\n\n"
     "      <div class=\"folders-sidebar__scrollable-position\">\n"),
    ("src/components/appMediaPlaybackController.ts",
     "import MusicListenTracker from '@helpers/musicListenTracker';\n",
     "import MusicListenTracker from '@helpers/musicListenTracker';\n"
     "import {isMusicMid} from '@components/plumaMusic/message'; // pluma\n"),
    ("src/components/appMediaPlaybackController.ts",
     "      this.musicListenTracker.onPlay(details);\n",
     "      // pluma: a track of the Music section is reported by the section's own method\n"
     "      if(isMusicMid(details.message.mid)) this.musicListenTracker.finish();\n"
     "      else this.musicListenTracker.onPlay(details);\n"),
    ("src/components/chat/audio.tsx",
     "import {openSavedMusicTab} from '@components/savedMusicActions';\n",
     "import {openSavedMusicTab} from '@components/savedMusicActions';\n"
     "import {isMusicMid} from '@components/plumaMusic/message'; // pluma\n"
     "import openPlayer, {shareCurrent} from '@components/plumaMusic/fullPlayer'; // pluma\n"
     "import ChatsBarCover from '@components/plumaMusic/chatsBarCover'; // pluma\n"),
    ("src/components/chat/audio.tsx",
     "    const mid = +plate.container.dataset.mid;\n",
     "    const mid = +plate.container.dataset.mid;\n"
     "    // pluma: a track of the Music section opens the section's full player\n"
     "    if(isMusicMid(mid)) {\n"
     "      openPlayer();\n"
     "      return;\n"
     "    }\n\n"),
    ("src/components/chat/audio.tsx",
     "            {volumeSelector.btn}\n",
     "            {/* pluma: a track of the Music section goes to a chat from here too */}\n"
     "            <Show when={sectionMid()}>\n"
     "              <Button.Icon\n"
     "                icon=\"forward\"\n"
     "                noRipple\n"
     "                aria-label={I18n.format('Forward', true)}\n"
     "                onClick={(e) => { cancelEvent(e); shareCurrent(); }}\n"
     "              />\n"
     "            </Show>\n"
     "            {volumeSelector.btn}\n"),
    # The section's music has its cover here, and one speed: with no button of it the speed
    # chosen for audio files would stay with no way back (the owner, 2026-12-22).
    ("src/components/chat/audio.tsx",
     "            {playbackRateButton.element}\n",
     "            <Show when={!sectionMid()}>{playbackRateButton.element}</Show>{/* pluma */}\n"),
    ("src/components/chat/audio.tsx",
     "          <TopbarPlate.Content class={classNames('hover-effect', inert() && 'pinned-audio-content-inert')} ripple clickable disabled={inert()}>\n",
     "          <Show when={sectionMid()}><ChatsBarCover mid={sectionMid()} /></Show>{/* pluma */}\n"
     "          <TopbarPlate.Content class={classNames('hover-effect', inert() && 'pinned-audio-content-inert')} ripple clickable disabled={inert()}>\n"),
    ("src/components/appMediaPlaybackController.ts",
     "    this._playbackRate = this.playbackRates[mediaType];\n",
     "    this._playbackRate = isMusicMid(message.mid) ? 1 : this.playbackRates[mediaType]; // pluma: the section's music has one speed\n"),
    ("src/components/chat/audio.tsx",
     "import {createSignal, JSX} from 'solid-js';\n",
     "import {createSignal, JSX, Show} from 'solid-js';\n"),
    ("src/components/chat/audio.tsx",
     "  const [inert, setInert] = createSignal(false);\n",
     "  const [inert, setInert] = createSignal(false);\n"
     "  const [sectionMid, setSectionMid] = createSignal<number>(); // pluma: the message of the track of the Music section that plays\n"),
    ("src/components/chat/audio.tsx",
     "    setInert(!isSavedMusic && isLocal);\n",
     "    setSectionMid(isMusicMid(message.mid) ? message.mid : undefined); // pluma\n"
     "    setInert(!isSavedMusic && isLocal && !sectionMid());\n"),
    ("src/lib/appImManager.ts",
     "import useLockScreenShortcut from '@appManagers/utils/useLockScreenShortcut';\n",
     "import useLockScreenShortcut from '@appManagers/utils/useLockScreenShortcut';\n"
     "import {coversChats, leaveForChat} from '@components/plumaMusic/shell'; // pluma\n"),
    ("src/lib/appImManager.ts",
     "    if(peerId === NULL_PEER_ID || !peerId) {\n"
     "      return;\n"
     "    }\n\n"
     "    peerId = options.peerId = await this.getPeerMigratedTo(peerId) || peerId;\n",
     "    if(peerId === NULL_PEER_ID || !peerId) {\n"
     "      return;\n"
     "    }\n\n"
     "    leaveForChat(); // pluma: the Music section of a wide window lies over the chats\n"
     "    peerId = options.peerId = await this.getPeerMigratedTo(peerId) || peerId;\n"),
    ("src/lib/appImManager.ts",
     "    return !mediaSizes.isMobile || this.tabId === APP_TABS.CHAT;\n",
     "    if(coversChats()) return false; // pluma: the Music section of a wide window\n"
     "    return !mediaSizes.isMobile || this.tabId === APP_TABS.CHAT;\n"),
    ("src/lib/appImManager.ts",
     "        (Modes.a11y && shouldPreserveKeyboardFocus(e)) ||\n"
     "        overlayCounter.isOverlayActive ||\n",
     "        (Modes.a11y && shouldPreserveKeyboardFocus(e)) ||\n"
     "        coversChats() || // pluma\n"
     "        overlayCounter.isOverlayActive ||\n"),
    ("src/lib/appImManager.ts",
     "    const good = !(!peerId || overlayCounter.isOverlayActive ||",
     "    const good = !(!peerId || coversChats() /* pluma */ || overlayCounter.isOverlayActive ||"),
)
# What the section's sources rely on in upstream: a local message plays without a
# chat, the media of a message is removed once another plays, the queue is asked
# for the next track, the timecode is set before the media loads.
MUSIC_SECTION_USES = (
    ("src/components/appMediaPlaybackController.ts",
     "        } else if(!listLoader.repositionTo?.(mid, peerId)) {\n"),
    ("src/components/appMediaPlaybackController.ts",
     "      if(details?.clean) {\n        this.removeMedia(media);\n"),
    ("src/components/appMediaPlaybackController.ts",
     "      return listLoader.goRound(length, dispatchJump);\n"),
    ("src/components/appMediaPlaybackController.ts",
     "  public resolveWaitingForLoadMedia(peerId: PeerId, mid: number, isScheduled?: boolean, slot?: number) {\n"),
    ("src/components/wrappers/fakeAudioMessage.ts",
     "      local: true,\n"),
)


def verify_music_section(tree, sources):
    for rel, old, new in MUSIC_SECTION_EDITS:
        if tree.read(rel).count(new) != 1:
            raise PatchError(f"{rel}: the Music section, {new.strip().splitlines()[-1].strip()!r}, is not there")
    for rel, use in MUSIC_SECTION_USES:
        if tree.read(rel).count(use) != 1:
            raise PatchError(f"{rel}: {use.strip()!r} is not there; the Music section's player relies on it")
    # Its doors open only behind the key of the app config and the capability.
    gate = sources[MUSIC_SCHEMA_TS]
    if gate.count("  return capability > 0 && !!(appConfig as ") != 1:
        raise PatchError(f"{MUSIC_SCHEMA_TS}: isMusicShown is not both the app config's key and the capability")
    opened = {rel for rel, text in sources.items() if ".openMusic(" in text or "openMusicTab(" in text}
    expected = {"src/components/sidebarLeft/index.ts", "src/components/sidebarLeft/foldersSidebarContent/index.tsx",
                f"{MUSIC_DIR}/index.ts",
                # Pages of the section, from its player and from a message with its media.
                f"{MUSIC_DIR}/fullPlayer.tsx", f"{MUSIC_DIR}/bubble.tsx", f"{MUSIC_DIR}/toastLink.ts"}
    if opened != expected:
        raise PatchError(f"the Music section is opened from {sorted(opened)}, expected {sorted(expected)}")


def music_section(tree):
    for rel, use in MUSIC_SECTION_USES:
        tree.expect(rel, use)
    for rel, old, new in MUSIC_SECTION_EDITS:
        tree.replace(rel, old, new)


# --- The Music section in the chats ------------------------------------------------
# Tracks, albums and playlists as messages (tasks 150-155 of the server repository,
# ADR 0077 sections 7, 9 and 10; lines of the pinned tweb):
# - a message with the section's media: its picture is saved with the others
#   (appMessagesManager.ts saveMessageMedia), it is drawn by music/web/bubble.tsx
#   (bubbles.ts, beside a shared contact), named in the list of chats, in replies and in
#   notifications (messageForReply.ts, messagePreviewIcon.ts), and is music to the
#   filters of a chat (filterMessagesByInputFilter.ts) and to the rights to send;
# - the music of a chat mixes audio files with tracks, which bring no document:
#   upstream's queue takes a track as an item without a media (setTargets, processItem)
#   and, when it comes to one, hands the playing to the section's player (playItem),
#   whose queue goes on through both. A row of its own shows a track in the shared music
#   (appSearchSuper.ts), and the rows of a list count for the queue (audio.tsx,
#   findMediaTargets);
# - what a person listens to (music/web/listening.ts) stands in the title of the chat,
#   beside the name in the list of chats and in the profile, and has a key of its own
#   among the privacy settings;
# - the music kept in this browser (music/web/downloads.ts) has a storage of its own,
#   which the cleaner of the cache leaves alone and logging out clears.
MUSIC_CHAT_EDITS = (
    # the server keeps the media as its caption is edited
    ("src/lib/appManagers/appMessagesManager.ts",
     "      'messageMediaWebPage',\n      'messageMediaToDo'\n    ];\n",
     "      'messageMediaWebPage',\n      'messageMediaToDo',\n"
     "      'messageMediaPlumaTrack', // pluma: the caption of the Music section's\n"
     "      'messageMediaPlumaAlbum',\n"
     "      'messageMediaPlumaPlaylist'\n    ];\n"),
    ("src/lib/appManagers/appMessagesManager.ts",
     "      message.entities = options.caption.entities;\n",
     "      message.entities = options.caption.entities;\n"
     "      // pluma: typed by hand, as under a file\n"
     "      if(options.musicMedia) [message.message, message.entities] = parseMarkdown(message.message, message.entities || []);\n"),
    ("src/lib/appManagers/appMessagesManager.ts",
     "      // a widget forwarded is a copy (widget-sandbox",
     "      // pluma: a track forwarded with another timecode\n"
     "      if(message.media?._ === 'messageMediaPlumaTrack' && options.videoTimestamp !== undefined) {\n"
     "        message.media.start_ts = options.videoTimestamp || undefined;\n"
     "      }\n\n"
     "      // a widget forwarded is a copy (widget-sandbox"),
    ("src/lib/appManagers/appMessagesManager.ts",
     "      case 'messageMediaUnsupported': {\n        unsupported = true;\n",
     "      // pluma: the Music section's\n"
     "      case 'messageMediaPlumaTrack':\n"
     "      case 'messageMediaPlumaAlbum':\n"
     "      case 'messageMediaPlumaPlaylist': {\n"
     "        this.appPlumaMusicManager.saveMessageMedia(media);\n"
     "        break;\n"
     "      }\n\n"
     "      case 'messageMediaUnsupported': {\n        unsupported = true;\n"),
    ("src/lib/appManagers/appMessagesManager.ts",
     "      /** The text under the media as the server will send it (an inline widget's): the bubble shows it from the start. */\n",
     "      /** pluma: the media of the Music section `inputMedia` names by its id, for the bubble */\n"
     "      musicMedia: MessageMedia,\n"
     "      /** The text under the media as the server will send it (an inline widget's): the bubble shows it from the start. */\n"),
    ("src/lib/appManagers/appMessagesManager.ts",
     "      case 'messageMediaPending': {\n        media = inputMedia.messageMedia;\n",
     "      // pluma: the Music section's\n"
     "      case 'inputMediaPlumaTrack':\n"
     "      case 'inputMediaPlumaAlbum':\n"
     "      case 'inputMediaPlumaPlaylist': {\n"
     "        media = options.musicMedia;\n"
     "        break;\n"
     "      }\n\n"
     "      case 'messageMediaPending': {\n        media = inputMedia.messageMedia;\n"),
    # with no thread upstream names thread 0, which the server took for one with no messages
    ("src/lib/appManagers/appMessagesManager.ts",
     "        top_msg_id: historyType === HistoryType.Saved ? undefined : threadId,\n",
     "        top_msg_id: historyType === HistoryType.Saved ? undefined : threadId || undefined, // pluma\n"),
    ("src/lib/appManagers/utils/messages/filterMessagesByInputFilter.ts",
     "      neededDocTypes.push('audio');\n",
     "      neededDocTypes.push('audio');\n"
     "      neededContents['messageMediaPlumaTrack'] = true; // pluma: a track of the Music section\n"),
    ("src/components/wrappers/messageForReply.ts",
     "import getMessageForReplyContent from '@components/wrappers/messageForReplyContent';\n",
     "import getMessageForReplyContent from '@components/wrappers/messageForReplyContent';\n"
     "import {getMusicName} from '@components/plumaMusic/media'; // pluma\n"),
    ("src/components/wrappers/messageForReply.ts",
     "        case 'messageMediaInvoice': {\n          if(media.extended_media",
     "        // pluma: the Music section's\n"
     "        case 'messageMediaPlumaTrack':\n"
     "        case 'messageMediaPlumaAlbum':\n"
     "        case 'messageMediaPlumaPlaylist': {\n"
     "          const name = getMusicName(media, plain);\n"
     "          addPart(undefined, plain ? name : wrapEmojiText(name));\n"
     "          break;\n"
     "        }\n\n"
     "        case 'messageMediaInvoice': {\n          if(media.extended_media"),
    ("src/components/wrappers/messagePreviewIcon.ts",
     "import type {MessageMedia} from '@layer';\n",
     "import type {MessageMedia} from '@layer';\n"
     "import {getMusicIcon} from '@components/plumaMusic/media'; // pluma\n"),
    ("src/components/wrappers/messagePreviewIcon.ts",
     "    case 'messageMediaInvoice':\n",
     "    case 'messageMediaPlumaTrack': // pluma: the Music section's\n"
     "    case 'messageMediaPlumaAlbum':\n"
     "    case 'messageMediaPlumaPlaylist':\n"
     "      return getMusicIcon(media);\n"
     "    case 'messageMediaInvoice':\n"),
    ("src/components/chat/bubbles.ts",
     "import {AudioElement, DeferredMediaElement, isAudioElement} from '@components/audio';\n",
     "import {AudioElement, DeferredMediaElement, isAudioElement} from '@components/audio';\n"
     "import {wrapMusicMessage} from '@components/plumaMusic/bubble'; // pluma\n"),
    ("src/components/chat/bubbles.ts",
     "        case 'messageMediaPoll': {\n          if(message._ === 'message') {\n",
     "        // pluma: the Music section's\n"
     "        case 'messageMediaPlumaTrack':\n"
     "        case 'messageMediaPlumaAlbum':\n"
     "        case 'messageMediaPlumaPlaylist': {\n"
     "          noAttachmentDivNeeded = true;\n"
     "          context.mediaRequiresMessageDiv = true;\n"
     "          const {element, foot} = wrapMusicMessage({\n"
     "            message: message as Message.message,\n"
     "            media: context.messageMedia,\n"
     "            threadId: this.chat.threadId,\n"
     "            middleware,\n"
     "            lazyLoadQueue: this.lazyLoadQueue,\n"
     "            onCardClick: (box, callback) => this.webPageClickCallbacks.set(box, callback)\n"
     "          });\n"
     "          if(!foot) {\n"
     "            bubble.classList.add('has-webpage');\n"
     "            messageDiv.classList.add('mt-bigger');\n"
     "          }\n\n"
     "          messageDiv.prepend(element);\n"
     "          if(foot && isMessageEmpty && timeSpan) appendBubbleTime(bubble, foot, () => foot.append(timeSpan));\n"
     "          break;\n"
     "        }\n\n"
     "        case 'messageMediaPoll': {\n          if(message._ === 'message') {\n"),
    ("src/components/audio.tsx",
     "      selectors = [justAudioSelector];\n",
     "      selectors = [justAudioSelector, `.pluma-track${attr}`]; // pluma: a chat's music has the Music section's tracks too\n"),
    ("src/components/appMediaPlaybackController.ts",
     "        processItem: (message: Message.message) => {\n          this.addMedia(",
     "        processItem: (message: Message.message) => {\n"
     "          // pluma: a track of the Music section has no document in its message (playItem)\n"
     "          if(message.media?._ === 'messageMediaPlumaTrack') return {peerId: message.peerId, mid: message.mid};\n"
     "          this.addMedia("),
    ("src/components/appMediaPlaybackController.ts",
     "    /* if(isSafari) {\n      media.autoplay = true;\n    } */\n\n    media.play();\n",
     "    // pluma: the queue of a chat has come to a track of the Music section: its player goes on from there\n"
     "    const message = !media && (isScheduled ?\n"
     "      apiManagerProxy.getMessageFromStorage(`${peerId}_scheduled`, mid) :\n"
     "      apiManagerProxy.getMessageByPeer(peerId, mid));\n"
     "    if(message?._ === 'message' && message.media?._ === 'messageMediaPlumaTrack') {\n"
     "      const {threadId} = this.searchContext;\n"
     "      import('@components/plumaMusic/chatPlay').then(({playMessage}) => playMessage(message, threadId));\n"
     "      return;\n"
     "    }\n\n"
     "    /* if(isSafari) {\n      media.autoplay = true;\n    } */\n\n    media.play();\n"),
    ("src/components/appSearchSuper.ts",
     "  private async processDocumentFilter({message, inputFilter, middleware}: ProcessSearchSuperResult) {\n",
     "  private async processDocumentFilter({message, inputFilter, middleware}: ProcessSearchSuperResult) {\n"
     "    // pluma: a track of the Music section among the audio files\n"
     "    if(message.media?._ === 'messageMediaPlumaTrack') {\n"
     "      const {wrapMusicRow} = await import('@components/plumaMusic/bubble');\n"
     "      return {message, element: await wrapMusicRow({\n"
     "        message,\n"
     "        threadId: this.searchContext.threadId,\n"
     "        showSender: this.showSender,\n"
     "        middleware,\n"
     "        lazyLoadQueue: this.lazyLoadQueue\n"
     "      })};\n"
     "    }\n\n"),
    ("src/components/popups/forward.tsx",
     "      } else if(media._ === 'game') {\n        action = 'send_games';\n",
     "      } else if(media._ === 'game') {\n        action = 'send_games';\n"
     "      } else if(isMusicMedia(media as any)) { // pluma: the Music section's go by the right to send music\n"
     "        action = 'send_audios';\n"),
    ("src/components/popups/forward.tsx",
     "import toHHMMSS from '@helpers/string/toHHMMSS';\n",
     "import toHHMMSS from '@helpers/string/toHHMMSS';\n"
     "import {getMusicInput, isMusicMedia} from '@components/plumaMusic/media'; // pluma\n"
     "import type {ForwardMusic} from '@components/plumaMusic/share'; // pluma\n"),
    # The window of forwarding sends an item of the section as a message of its own, as it does a story,
    # and shows the timecode of a track over its field (music/web/share.tsx).
    ("src/components/popups/forward.tsx",
     "  videoTimestamp?: number\n) {\n  const managers = bindManagersToSession(rootScope.managers);\n"
     "  const chatRightsActions: ChatRights[] = story ? ['send_media'] : peerIdMids",
     "  videoTimestamp?: number,\n"
     "  /** pluma: an item of the Music section sent, or the timecode of the track forwarded */\n"
     "  music?: ForwardMusic\n"
     ") {\n  const managers = bindManagersToSession(rootScope.managers);\n"
     "  const {getForwardedMusic} = await import('@components/plumaMusic/share'); // pluma\n"
     "  const isSendingMusic = !!music;\n"
     "  if(!story) music ??= await getForwardedMusic(managers, peerIdMids);\n"
     "  const chatRightsActions: ChatRights[] = story ? ['send_media'] : isSendingMusic ? ['send_audios'] : peerIdMids"),
    ("src/components/popups/forward.tsx",
     "  if(story) {\n    messageCount = 1;\n",
     "  if(isSendingMusic) messageCount = 1; // pluma\n"
     "  if(story) {\n    messageCount = 1;\n"),
    ("src/components/popups/forward.tsx",
     "    let success: boolean;\n    if(openChat) {\n",
     "    const musicMedia = music?.getMedia(); // pluma\n"
     "    const timestamp = music ? music.getTimecode() : videoTimestamp;\n"
     "    let success: boolean;\n    if(openChat && !musicMedia) {\n"),
    ("src/components/popups/forward.tsx",
     "initMessagesForward(peerIdMids, videoTimestamp);\n",
     "initMessagesForward(peerIdMids, timestamp); // pluma\n"),
    ("src/components/popups/forward.tsx",
     "        forwarding: peerIdMids,\n        forwardParams: {videoTimestamp},\n        media: storyMedia,\n",
     "        // pluma: a track, an album or a playlist goes as a message of its own\n"
     "        forwarding: musicMedia ? undefined : peerIdMids,\n"
     "        forwardParams: {videoTimestamp: timestamp},\n"
     "        media: musicMedia ? getMusicInput(musicMedia) : storyMedia,\n"
     "        musicMedia,\n"),
    ("src/components/popups/forward.tsx",
     "      const openChat = !story && ",
     "      const openChat = !story && !isSendingMusic && "),
    ("src/components/popups/forward.tsx",
     "    multiSelect: 'hidden',\n",
     "    multiSelect: isSendingMusic ? 'enabled' : 'hidden', // pluma: the chats are chosen, then Send\n"),
    ("src/components/popups/forward.tsx",
     "      const isFooterHidden = () => !canCopyLink &&",
     "      const isFooterHidden = () => !music?.panel && !canCopyLink &&"),
    ("src/components/popups/forward.tsx",
     "          <Animated type=\"cross-fade\" itemClass=\"popup-forward-footer-item\">\n",
     "          {music?.panel?.()}\n"
     "          <Animated type=\"cross-fade\" itemClass=\"popup-forward-footer-item\">\n"),
    ("src/components/popups/forward.tsx",
     "    onClose: () => {\n      listenerSetter.removeAll();\n",
     "    onClose: () => {\n      music?.onClose(); // pluma\n      listenerSetter.removeAll();\n"),
    ("src/components/chat/input.ts",
     "    media?: InputMedia,\n    sendTextParams?:",
     "    media?: InputMedia,\n"
     "    /** pluma: `media` of the Music section, as the bubble shows it */\n"
     "    musicMedia?: MessageMedia,\n"
     "    sendTextParams?:"),
    ("src/components/chat/input.ts",
     "    forwarding,\n    media,\n    sendTextParams = {},\n",
     "    forwarding,\n    media,\n    musicMedia,\n    sendTextParams = {},\n"),
    ("src/components/chat/input.ts",
     "      managers.appMessagesManager.sendOther({...sendingParams, inputMedia: media});\n    }\n",
     "      managers.appMessagesManager.sendOther({...sendingParams, inputMedia: media, musicMedia}); // pluma\n    }\n"),
    # nothing goes, and the window stays, while no chat is chosen
    ("src/components/popups/forward.tsx",
     "                    onClick: () => {\n                      resetSendOptions();\n",
     "                    onClick: () => {\n"
     "                      if(music && !starsState.store.selectedPeers.length) return; // pluma\n"
     "                      resetSendOptions();\n"),
    # a caption under the section's media keeps its formatting
    ("src/lib/appManagers/appMessagesManager.ts",
     "          message: message.message,\n          entities: undefined,\n          clear_draft: options.clearDraft,\n",
     "          message: message.message,\n"
     "          entities: options.musicMedia && message.entities ? this.getInputEntities(message.entities) : undefined, // pluma\n"
     "          clear_draft: options.clearDraft,\n"),
    # Under the paperclip the section's music stands second, after the photos and videos, in place of
    # upstream's own "Music", whose search is an inline bot Pluma has none of.
    ("src/components/chat/input.ts",
     "      // verify: () => getSendMediaRights().then(({photos, videos}) => photos && videos)\n    }, {\n"
     "      icon: 'note',\n      richMessageAction: 'audio',\n",
     "      // verify: () => getSendMediaRights().then(({photos, videos}) => photos && videos)\n    }, {\n"
     "      // pluma: the Music section's\n"
     "      icon: 'note',\n"
     "      text: 'Pluma.Music.Title',\n"
     "      onClick: async() => {\n"
     "        const {default: showMusicPicker} = await import('@components/plumaMusic/picker');\n"
     "        showMusicPicker(this.chat);\n"
     "      },\n"
     "      verify: async() => (\n"
     "        !this.editMsgId && !this.isWelcomeComposer && !this.ephemeralComposer &&\n"
     "        isMusicShown(await apiManagerProxy.getAppConfig())\n"
     "      )\n"
     "    }, {\n"
     "      icon: 'note',\n      richMessageAction: 'audio',\n"),
    ("src/components/chat/input.ts",
     "        const [{music_search_username}, myMusicIds] = await Promise.all([\n",
     "        if(isMusicShown(await apiManagerProxy.getAppConfig())) return false; // pluma: the section's stands above\n"
     "        const [{music_search_username}, myMusicIds] = await Promise.all([\n"),
    ("src/components/chat/input.ts",
     "import {POSTING_NOT_ALLOWED_MAP} from '@components/chat/postingNotAllowedMap';\n",
     "import {POSTING_NOT_ALLOWED_MAP} from '@components/chat/postingNotAllowedMap';\n"
     "import {isMusicShown} from '@components/plumaMusic/schema'; // pluma\n"),
    # What a person listens to (task 154): in the title of a private chat in the place of "online", with
    # nothing typed; a mark beside the name in the list of chats; the strip of the profile, over the
    # profile's own music while it lasts; and the key of its own among the privacy settings.
    ("src/lib/rootScope.ts",
     "  'star_gift_list_update': {peerId: PeerId},\n",
     "  'star_gift_list_update': {peerId: PeerId},\n"
     "  'pluma_music_listening': Listening, // pluma: a person started another track, or stopped\n"
     "  'pluma_music_downloads': DownloadChange[], // pluma: the music kept in this browser\n"),
    ("src/lib/rootScope.ts",
     "import type {MyDraftMessage} from '@appManagers/appDraftsManager';\n",
     "import type {MyDraftMessage} from '@appManagers/appDraftsManager';\n"
     "import type {DownloadChange, Listening} from '@components/plumaMusic/types'; // pluma\n"),
    ("src/lib/appImManager.ts",
     "import getUserStatusString from '@components/wrappers/getUserStatusString';\n",
     "import getUserStatusString from '@components/wrappers/getUserStatusString';\n"
     "import {getListeningStatus} from '@components/plumaMusic/listeningViews'; // pluma\n"),
    ("src/lib/appImManager.ts",
     "  private async getUserStatus(userId: UserId, ignoreSelf?: boolean) {\n",
     "  private async getUserStatus(userId: UserId, ignoreSelf?: boolean, listening?: boolean) {\n"),
    ("src/lib/appImManager.ts",
     "      let typingEl = await this.getPeerTyping(userId.toPeerId());\n",
     "      let typingEl = await this.getPeerTyping(userId.toPeerId());\n"
     "      if(!typingEl && listening) typingEl = getListeningStatus(userId.toPeerId()); // pluma\n"),
    ("src/lib/appImManager.ts",
     "  private async getPeerStatus(peerId: PeerId, ignoreSelf?: boolean, noTyping?: boolean) {\n",
     "  private async getPeerStatus(peerId: PeerId, ignoreSelf?: boolean, noTyping?: boolean, listening?: boolean) {\n"),
    ("src/lib/appImManager.ts",
     "      promise = this.getUserStatus(peerId.toUserId(), ignoreSelf);\n",
     "      promise = this.getUserStatus(peerId.toUserId(), ignoreSelf, listening);\n"),
    ("src/lib/appImManager.ts",
     "    /** the element is as wide as its status: a status saying something else resizes it as it crossfades */\n",
     "    /** pluma: what the person listens to stands in the place of the status */\n"
     "    listening?: boolean,\n"
     "    /** the element is as wide as its status: a status saying something else resizes it as it crossfades */\n"),
    ("src/lib/appImManager.ts",
     "    const result = await this.getPeerStatus(peerId, ignoreSelf, noTyping);\n",
     "    const result = await this.getPeerStatus(peerId, ignoreSelf, noTyping, options.listening);\n"),
    ("src/components/chat/topbar.ts",
     "import {ChatType} from './chatType';\n",
     "import {ChatType} from './chatType';\n"
     "import {onListeningChange} from '@components/plumaMusic/listening'; // pluma\n"),
    ("src/components/chat/topbar.ts",
     "          element: this.subtitle,\n          needClear,\n          useWhitespace: false,\n          middleware\n",
     "          element: this.subtitle,\n          needClear,\n          useWhitespace: false,\n"
     "          listening: true, // pluma\n"
     "          middleware\n"),
    ("src/components/chat/topbar.ts",
     "      const interval = window.setInterval(() => setAuto(), 60e3);\n\n      middleware.onDestroy(() => {\n"
     "        clearInterval(interval);\n",
     "      const interval = window.setInterval(() => setAuto(), 60e3);\n"
     "      const unfollow = onListeningChange(peerId, () => setAuto()); // pluma\n\n"
     "      middleware.onDestroy(() => {\n"
     "        unfollow();\n"
     "        clearInterval(interval);\n"),
    ("src/components/dialogElement.ts",
     "    titleSpanContainer.append(peerTitle.element);\n",
     "    titleSpanContainer.append(peerTitle.element);\n"
     "    // pluma: the mark of a person who listens to music now\n"
     "    if(peerId.isUser() && !isSavedDialog && this.middlewareHelper) {\n"
     "      appendListeningMark(titleSpanContainer, peerId, this.middlewareHelper.get());\n"
     "    }\n"),
    ("src/components/dialogElement.ts",
     "import middlewarePromise from '@helpers/middlewarePromise';\n",
     "import middlewarePromise from '@helpers/middlewarePromise';\n"
     "import {appendListeningMark} from '@components/plumaMusic/listeningViews'; // pluma\n"),
    ("src/components/peerProfile.tsx",
     "          value.hasSavedMusic && 'has-music',\n",
     "          (value.hasSavedMusic || !!getProfileListening(value.peerId)) && 'has-music', // pluma\n"),
    ("src/components/peerProfile.tsx",
     "    wrapSolidComponent(PeerProfile.PinnedMusic, middleware.get()),\n",
     "    wrapSolidComponent(() => ListeningStrip({peerId: context.peerId}), middleware.get()), // pluma: over the profile's own\n"
     "    wrapSolidComponent(PeerProfile.PinnedMusic, middleware.get()),\n"),
    ("src/components/peerProfile.tsx",
     "import {openSavedMusicTab} from '@components/savedMusicActions';\n",
     "import {openSavedMusicTab} from '@components/savedMusicActions';\n"
     "import {getProfileListening, ListeningStrip} from '@components/plumaMusic/listeningViews'; // pluma\n"),
    ("src/components/sidebarLeft/tabs/privacyAndSecurity.tsx",
     "          tab.slider.createTab(hotReloadGuard.tabs.AppPrivacySavedMusicTab).open();\n        });\n",
     "          tab.slider.createTab(hotReloadGuard.tabs.AppPrivacySavedMusicTab).open();\n        });\n"
     "        // pluma: what the user listens to in the Music section, a key of its own\n"
     "        if(isMusicShown(await apiManagerProxy.getAppConfig())) {\n"
     "          addRow('inputPrivacyKeyPlumaListening', i18n('Pluma.Music.ListeningPrivacy'), () => {\n"
     "            tab.slider.createTab(AppPlumaMusicPrivacyTab).open();\n"
     "          });\n"
     "        }\n"),
    ("src/components/sidebarLeft/tabs/privacyAndSecurity.tsx",
     "import apiManagerProxy from '@lib/apiManagerProxy';\n",
     "import apiManagerProxy from '@lib/apiManagerProxy';\n"
     "import {isMusicShown} from '@components/plumaMusic/schema'; // pluma\n"
     "import {AppPlumaMusicPrivacyTab} from '@components/plumaMusic/tabs'; // pluma\n"),
    # The music kept in this browser (task 153, music/web/downloads.ts): a Cache Storage of its own, which
    # the cleaner of the cache does not know (watchedCachedStorageNames of constants.ts lists what it
    # clears) and the last logout clears with the others; an account that leaves others behind takes its
    # own files with it. A file goes through upstream's download and is then taken out of its cache.
    ("src/lib/files/cacheStorage.ts",
     "  cachedHlsStreamChunks: {\n    encryptable: true\n  }\n",
     "  cachedHlsStreamChunks: {\n    encryptable: true\n  },\n"
     "  // pluma: the downloads of the Music section; not encryptable, or a change of the passcode would clear them\n"
     "  plumaMusic: {\n    encryptable: false\n  }\n"),
    ("src/lib/appManagers/apiFileManager.ts",
     "  private delete(fileName: string) {\n",
     "  public delete(fileName: string) { // pluma: the Music section moves its downloads to a storage of their own\n"),
    ("src/lib/appManagers/apiManager.ts",
     "        await import('@lib/wallet/vault').then(({default: WalletVault}) => new WalletVault(userId).wipe()).catch(noop);\n",
     "        await import('@lib/wallet/vault').then(({default: WalletVault}) => new WalletVault(userId).wipe()).catch(noop);\n"
     "        // pluma: nor does the music it keeps in this browser\n"
     "        await wipeDownloads(userId).catch((err) => this.log.error('the downloads were not wiped', err));\n"),
    ("src/lib/appManagers/apiManager.ts",
     "import CacheStorageController from '@lib/files/cacheStorage';\n",
     "import CacheStorageController from '@lib/files/cacheStorage';\n"
     "import {wipeDownloads} from '@components/plumaMusic/downloads'; // pluma\n"),
    ("src/components/sidebarLeft/tabs/dataAndStorage/index.tsx",
     "      <StorageQuota controlsRef={(localControls) => controls = localControls} />\n",
     "      <DownloadsSection /> {/* pluma: the music kept in this browser */}\n"
     "      <StorageQuota controlsRef={(localControls) => controls = localControls} />\n"),
    ("src/components/sidebarLeft/tabs/dataAndStorage/index.tsx",
     "import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';\n",
     "import {hotReloadGuard} from '@lib/solidjs/hotReloadGuardProvider';\n"
     "import DownloadsSection from '@components/plumaMusic/downloadsRow'; // pluma\n"),
)


def verify_music_chats(tree):
    for rel, old, new in MUSIC_CHAT_EDITS:
        if tree.read(rel).count(new) != 1:
            raise PatchError(f"{rel}: the Music section in the chats, {new.strip().splitlines()[-1].strip()!r}, is not there")


def music_chats(tree):
    for rel, old, new in MUSIC_CHAT_EDITS:
        tree.replace(rel, old, new)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", required=True, help="the tweb checkout")
    ap.add_argument("--upstream", required=True, help="upstream.env")
    ap.add_argument("--app", required=True, help="config/app.env")
    ap.add_argument("--server-url", required=True, help="the WebSocket URL of the server, wss://<host>/apiws")
    ap.add_argument("--rsa-public-key", required=True, help="PKCS#1 PEM of the server key")
    ap.add_argument("--target", required=True, help="server or dev (recorded for ci/build.sh)")
    ap.add_argument("--build-id", required=True, help="the commit of this repository the build is made from")
    ap.add_argument("--edge-ws-urls", default="",
                    help="the WebSocket URLs of the server's edges, comma-separated, wss://<host>/apiws (none by default)")
    a = ap.parse_args(argv)
    try:
        c = Config(load_env(a.upstream), load_env(a.app), a.server_url,
                   pathlib.Path(a.rsa_public_key).read_text(), a.target, a.build_id, a.edge_ws_urls)
        tree = Tree(a.source)
        patch(tree, c)
        verify(tree, c)
        tree.write(RECORD, json.dumps(c.record(), indent=2) + "\n")
    except PatchError as e:
        print(f"patch: {e}", file=sys.stderr)
        return 1
    print(f"patch: \"{c.app_name}\", api_id {c.api_id}, layer {c.layer}, server {c.server_url}, "
          f"edges {', '.join(c.edge_ws_urls) or 'none'}, server key {c.fingerprint:#018x} ({c.fingerprint})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
