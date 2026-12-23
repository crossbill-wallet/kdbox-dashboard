#!/usr/bin/env python3
"""
Crossbill Mining Dashboard (the KD Box Dashboard until 0.3.0)

A web dashboard for Goldshell box miners mining BLAKE2b (XBT). Two kinds:

  kdbox      original KD Box miners converted with the kd-video800.sh script.
             The dashboard signs in over SSH and runs the status queries the
             script uses.
  goldshell  miners on Goldshell's stock firmware, such as the HS Box in its
             blake2b(SC) mode. The dashboard reads the miner's own web API on
             port 80 (and its miner API on 4028); nothing is installed on the
             miner and no SSH is needed. Stop and Resume switch the miner's
             idle power plan and need its dashboard password.

Runs on its own (macOS or Linux) or as a StartOS service.

  python3 kdbox_dashboard.py                    start the dashboard
  python3 kdbox_dashboard.py --demo             fake data, no miner is contacted
  python3 kdbox_dashboard.py --no-browser       do not open a browser tab
  python3 kdbox_dashboard.py set-password [PW]  set the sign-in password
                                                (read from stdin when left out)
  python3 kdbox_dashboard.py convert            convert an original KD Box to
                                                BLAKE2b over SSH and add it; asks
                                                for the details (or reads them as
                                                JSON from stdin with --json)
  python3 kdbox_dashboard.py --version

Settings, from environment variables:

  KDBOX_HOST      address to listen on     default 127.0.0.1
  KDBOX_PORT      port to listen on        default 8765
  KDBOX_DATA_DIR  miners, keys, password   default ~/.kdbox-dashboard
  KDBOX_SSH       ssh client to run        default ssh
  KDBOX_ADDRESSES the dashboard's .onion address(es), comma separated, put
                  in pairing codes so Crossbill can reach it over Tor. On
                  StartOS the package sets it.

Listening on 127.0.0.1 with no password set, the dashboard is open to this
computer only. On any other address it refuses to show anything until a
password is set.

Crossbill Wallet pairs with the dashboard (Pair Crossbill on the page) and
reads it over its own API under /api/mining/v1/, with a key the dashboard
can revoke at any time.

Python standard library only. Needs the OpenSSH client, 8.4 or later.
"""
import atexit
import base64
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import socket
import urllib.error
import urllib.request
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

VERSION = "0.4.2"

ARGS = sys.argv[1:]
DEMO = "--demo" in ARGS
NO_BROWSER = "--no-browser" in ARGS

HOST = os.environ.get("KDBOX_HOST", "127.0.0.1")
PORT = int(os.environ.get("KDBOX_PORT", "8765"))
DATA = os.path.abspath(os.path.expanduser(os.environ.get("KDBOX_DATA_DIR", "~/.kdbox-dashboard")))
SSH = os.environ.get("KDBOX_SSH", "ssh")
LOOPBACK = HOST in ("127.0.0.1", "localhost", "::1")
ADDRESSES = [a.strip().rstrip("/") for a in os.environ.get("KDBOX_ADDRESSES", "").split(",") if a.strip()]

POLL_SECONDS = 10
HISTORY_POINTS = 360  # one hour at 10 s
SESSION_SECONDS = 30 * 24 * 3600
COOKIE = "kdbox_session"
PBKDF2_ITERATIONS = 600_000
PAIR_CODE_SECONDS = 600
MAX_DEVICES = 20

MINERS_FILE = os.path.join(DATA, "miners.json")
AUTH_FILE = os.path.join(DATA, "auth.json")
DEVICES_FILE = os.path.join(DATA, "devices.json")
KEYS_DIR = os.path.join(DATA, "host-keys")
ICON_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icon.png")

D = "/mnt/config"
RPC = "/usr/bin/intminer-rpc"
# The script appends the miner program's output to its log and never trims it.
# The log shares the miner's 30 MB system storage, which it fills in about a
# week; after that nothing can be saved there, not even a safety stop. So every
# read keeps the log short: past 1 MB, only its last 200 lines stay. The file is
# rewritten in place, because the miner program holds it open.
TRIM_LOG = (
    "L={d}/kd-video800.log; "
    "[ -f $L ] && [ \"$(wc -c < $L)\" -gt %d ] && "
    "{{ tail -n 200 $L > $L.keep 2>/dev/null; cat $L.keep > $L 2>/dev/null; rm -f $L.keep; }}; "
    "B={d}/kd-video800-boot.log; [ -f $B ] && [ \"$(wc -c < $B)\" -gt 65536 ] && : > $B; "
).format(d=D)
# Before Convert writes anything: trim the log whatever its size, clear a
# half-written script, and report the free space in KB.
MAKE_ROOM_CMD = TRIM_LOG % 65536 + (
    "rm -f {d}/kd-video800.sh.new {d}/kd-video800.json.new; "
    "echo @@FREE; df -k {d} 2>/dev/null | tail -n 1; echo @@END"
).format(d=D)
STATUS_CMD = TRIM_LOG % 1048576 + (
    "echo @@SUMMARY; {rpc} summary 127.0.0.1 4028 2>/dev/null; "
    "echo @@DEVS; {rpc} devs 127.0.0.1 4028 2>/dev/null; "
    "echo @@LOG; tail -n 12 {d}/kd-video800.log 2>/dev/null; "
    "echo @@FAULT; cat {d}/kd-video800.fault 2>/dev/null; "
    "echo @@OFF; [ -e {d}/kd-video800.disabled ] && echo yes; "
    "echo @@CFG; cat {d}/kd-video800.json 2>/dev/null; "
    "echo @@END"
).format(rpc=RPC, d=D)
ACTIONS = {
    "stop": "sh {d}/kd-video800.sh stop".format(d=D),
    "resume": "sh {d}/kd-video800.sh resume".format(d=D),
    "clear": "rm -f {d}/kd-video800.fault; sh {d}/kd-video800.sh resume".format(d=D),
}

# The conversion script, by Mining Degen. It is not shipped with the dashboard:
# Convert downloads this one revision from his gist and checks it against the
# hash below, so a box only ever gets the script this release was tested with.
SCRIPT_URL = os.environ.get("KDBOX_SCRIPT_URL") or (
    "https://gist.githubusercontent.com/miningdegen/7c4dea0a4fb28be2a50e886328a581f0/raw/"
    "bbe1ac5e758d82610668f12ac0f810808bcfddd3/goldshell-kdbox-blake2b-800.sh")
SCRIPT_PAGE = "https://gist.github.com/miningdegen/7c4dea0a4fb28be2a50e886328a581f0"
SCRIPT_SHA256 = "eb57d33400b187b3eeb9d9dc60c79610f2f15f3a0c7af1bf0eff41d33dee155e"
SCRIPT_FILE = os.path.join(DATA, "kd-video800.sh")
# Root SSH passwords reported for the old KD Box firmware that still allows
# SSH. Convert tries them, in this order, when no password is given.
FACTORY_PASSWORDS = ("192837465", "!@#$%123")
# The password of the miner's own page, as shipped.
FACTORY_WEB_PASSWORD = "123456789"

lock = threading.Lock()
miners_seen = None   # (mtime, size) of miners.json as this process last read or wrote it
miners = []          # dicts: id, name, host, port, user, password
latest = {}          # id -> status dict
history = {}         # id -> deque of [timestamp, GH/s]
ssh_extra = {}       # id -> {ssh option: set(algorithms)}
wake = threading.Event()
login_lock = threading.Lock()
devices = []         # dicts: id, label, key_hash, paired, seen (Crossbill apps paired with this dashboard)
pair_codes = {}      # one-time code -> expiry (unix seconds)
ASKPASS = None


# ------------------------------------------------------------------ storage

def ensure_data_dir():
    os.makedirs(KEYS_DIR, exist_ok=True)
    try:
        os.chmod(DATA, 0o700)
    except OSError:
        pass


def write_json(path, obj):
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)


def miners_stamp():
    try:
        st = os.stat(MINERS_FILE)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def load_miners():
    global miners, miners_seen
    miners_seen = miners_stamp()
    try:
        with open(MINERS_FILE) as f:
            data = json.load(f)
        miners = [m for m in data if isinstance(m, dict) and m.get("id") and m.get("host")]
    except (OSError, ValueError):
        miners = []


def save_miners():
    global miners_seen
    write_json(MINERS_FILE, miners)
    miners_seen = miners_stamp()


def reload_miners_if_changed():
    """Picks up a miner that `convert` added from another process (the StartOS action)."""
    with lock:
        if miners_stamp() == miners_seen:
            return
        load_miners()
        ids = {m["id"] for m in miners}
        for store in (latest, history, ssh_extra):
            for gone in [k for k in store if k not in ids]:
                store.pop(gone, None)


def load_devices():
    global devices
    try:
        with open(DEVICES_FILE) as f:
            data = json.load(f)
        devices = [d for d in data if isinstance(d, dict) and d.get("id") and d.get("key_hash")]
    except (OSError, ValueError):
        devices = []


def save_devices():
    write_json(DEVICES_FILE, devices)


def safe_id(m):
    return re.sub(r"[^A-Za-z0-9_-]", "", str(m.get("id", "")))[:40] or "miner"


def key_file(m):
    return os.path.join(KEYS_DIR, safe_id(m))


def forget_key(m):
    try:
        os.remove(key_file(m))
    except FileNotFoundError:
        pass


def setup_runtime():
    """A private folder for the askpass helper, outside the data volume."""
    global ASKPASS
    runtime = tempfile.mkdtemp(prefix="kdbox-")
    atexit.register(shutil.rmtree, runtime, True)
    ASKPASS = os.path.join(runtime, "askpass.sh")
    with open(ASKPASS, "w") as f:
        f.write('#!/bin/sh\nprintf "%s\\n" "$KDBOX_PASS"\n')
    os.chmod(ASKPASS, 0o700)


# --------------------------------------------------------------------- auth

def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password):
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return "pbkdf2_sha256$%d$%s$%s" % (PBKDF2_ITERATIONS, _b64(salt), _b64(derived))


def check_password(password, stored):
    try:
        algo, iterations, salt, derived = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        got = hashlib.pbkdf2_hmac("sha256", password.encode(), _unb64(salt), int(iterations))
        return hmac.compare_digest(got, _unb64(derived))
    except (ValueError, TypeError, AttributeError):
        return False


def set_password(password):
    """Replace the password. A new secret signs out every session."""
    ensure_data_dir()
    write_json(AUTH_FILE, {
        "hash": hash_password(password),
        "secret": secrets.token_hex(32),
        "set": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })


_auth_cache = {"mtime": None, "data": {}}


def auth_data():
    """auth.json, read again whenever it changes, so Set Password needs no restart."""
    try:
        mtime = os.stat(AUTH_FILE).st_mtime_ns
    except FileNotFoundError:
        _auth_cache.update(mtime=None, data={})
        return {}
    if mtime != _auth_cache["mtime"]:
        try:
            with open(AUTH_FILE) as f:
                data = json.load(f)
            if not isinstance(data, dict):
                data = {"broken": True}
        except (OSError, ValueError):
            data = {"broken": True}
        _auth_cache.update(mtime=mtime, data=data)
    return _auth_cache["data"]


def password_set():
    a = auth_data()
    return bool(a.get("hash") or a.get("broken"))


def auth_required():
    return password_set() or not LOOPBACK


def setup_needed():
    """Reachable from other devices, but no password yet: show nothing."""
    return not LOOPBACK and not password_set()


def make_session():
    issued = str(int(time.time()))
    secret = auth_data().get("secret", "")
    sig = hmac.new(secret.encode(), ("kdbox-session|" + issued).encode(), hashlib.sha256).hexdigest()
    return issued + "." + sig


def session_valid(token):
    secret = auth_data().get("secret")
    if not secret or not token or "." not in token:
        return False
    issued, sig = token.split(".", 1)
    if not issued.isdigit():
        return False
    want = hmac.new(secret.encode(), ("kdbox-session|" + issued).encode(), hashlib.sha256).hexdigest()
    age = time.time() - int(issued)
    return hmac.compare_digest(sig, want) and -300 < age < SESSION_SECONDS


# ------------------------------------------------------------------ pairing
# Crossbill pairs once with a code from the dashboard page, and from then on
# sends a key of its own with each call. Only the key's hash is kept here.

def key_hash(key):
    return hashlib.sha256(("kdbox-device|" + key).encode()).hexdigest()


def pairing_urls(origin):
    """Where Crossbill can reach this dashboard: its onions, then the page's own address if it's one."""
    urls = [a for a in ADDRESSES if re.match(r"^https?://[a-z2-7]{56}\.onion(:\d+)?$", a)]
    origin = str(origin or "").rstrip("/")
    if re.match(r"^https?://[a-z2-7]{56}\.onion(:\d+)?$", origin) and origin not in urls:
        urls.append(origin)
    return urls


def new_pair_code(origin):
    now = time.time()
    code = secrets.token_urlsafe(18)
    with lock:
        for c in [c for c, exp in pair_codes.items() if exp < now]:
            del pair_codes[c]
        pair_codes[code] = now + PAIR_CODE_SECONDS
    urls = pairing_urls(origin)
    payload = {"v": 1, "kind": "kdbox", "urls": urls, "code": code, "exp": int((now + PAIR_CODE_SECONDS) * 1000)}
    text = "kdbox://pair?c=" + _b64(json.dumps(payload, separators=(",", ":")).encode())
    return {"text": text, "svg": qr_svg(text), "expires": payload["exp"], "urls": urls}


def take_pair_code(code):
    """Uses up a pairing code. True if it was a live one."""
    now = time.time()
    with lock:
        match = None
        for c, exp in pair_codes.items():
            if hmac.compare_digest(c.encode(), str(code).encode()):
                match = (c, exp)
        if not match:
            return False
        del pair_codes[match[0]]
        return match[1] >= now


def pair_device(label):
    key = secrets.token_urlsafe(32)
    label = re.sub(r"[\x00-\x1f]", "", str(label or "")).strip()[:40] or "Crossbill"
    d = {"id": secrets.token_hex(6), "label": label, "key_hash": key_hash(key),
         "paired": int(time.time()), "seen": int(time.time())}
    with lock:
        devices.append(d)
        while len(devices) > MAX_DEVICES:
            devices.pop(0)
        save_devices()
    return d, key


def device_for(header):
    """The paired device whose key is in an Authorization header, or None."""
    if not header.startswith("Bearer "):
        return None
    want = key_hash(header[7:].strip())
    now = int(time.time())
    with lock:
        for d in devices:
            if hmac.compare_digest(d["key_hash"], want):
                if now - d.get("seen", 0) > 600:
                    d["seen"] = now
                    save_devices()
                return d
    return None


def device_list():
    with lock:
        return [{"id": d["id"], "label": d["label"], "paired": d.get("paired"), "seen": d.get("seen")} for d in devices]


# ---------------------------------------------------------------------- qr
# A QR code encoder (byte mode, error correction level M), enough for a pairing
# code. Standard library only. Follows ISO/IEC 18004 as Project Nayuki's
# reference implementation lays it out.

_QR_ECC_PER_BLOCK_M = (None, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
                       26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28)
_QR_BLOCKS_M = (None, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
                17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49)


def _qr_raw_modules(ver):
    n = (16 * ver + 128) * ver + 64
    if ver >= 2:
        align = ver // 7 + 2
        n -= (25 * align - 10) * align - 55
        if ver >= 7:
            n -= 36
    return n


def _qr_data_codewords(ver):
    return _qr_raw_modules(ver) // 8 - _QR_ECC_PER_BLOCK_M[ver] * _QR_BLOCKS_M[ver]


def _gf_mul(x, y):
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree):
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data, divisor):
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def qr_matrix(text):
    """The QR code for text as rows of booleans (True is dark), without the quiet zone."""
    data = text.encode("utf-8")
    for ver in range(1, 41):
        count_bits = 8 if ver < 10 else 16
        if 4 + count_bits + 8 * len(data) <= _qr_data_codewords(ver) * 8:
            break
    else:
        raise ValueError("too long for a QR code")
    capacity = _qr_data_codewords(ver)
    bits = []

    def put(value, n):
        bits.extend((value >> i) & 1 for i in reversed(range(n)))

    put(0b0100, 4)
    put(len(data), count_bits)
    for b in data:
        put(b, 8)
    put(0, min(4, capacity * 8 - len(bits)))
    put(0, -len(bits) % 8)
    pad = 0xEC
    while len(bits) < capacity * 8:
        put(pad, 8)
        pad ^= 0xEC ^ 0x11
    words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]

    # Error correction, in blocks, interleaved
    blocks_n, ecc_len = _QR_BLOCKS_M[ver], _QR_ECC_PER_BLOCK_M[ver]
    raw = _qr_raw_modules(ver) // 8
    short_n = blocks_n - raw % blocks_n
    short_len = raw // blocks_n
    div = _rs_divisor(ecc_len)
    blocks, k = [], 0
    for i in range(blocks_n):
        n = short_len - ecc_len + (0 if i < short_n else 1)
        dat = words[k:k + n]
        k += n
        ecc = _rs_remainder(dat, div)
        if i < short_n:
            dat.append(0)
        blocks.append(dat + ecc)
    codewords = []
    for i in range(len(blocks[0])):
        for j, blk in enumerate(blocks):
            if i != short_len - ecc_len or j >= short_n:
                codewords.append(blk[i])

    size = ver * 4 + 17
    mod = [[False] * size for _ in range(size)]
    fn = [[False] * size for _ in range(size)]

    def setf(x, y, dark):
        mod[y][x] = dark
        fn[y][x] = True

    for i in range(size):
        setf(6, i, i % 2 == 0)
        setf(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < size and 0 <= y < size:
                    setf(x, y, max(abs(dx), abs(dy)) not in (2, 4))
    if ver > 1:
        na = ver // 7 + 2
        step = (ver * 8 + na * 3 + 5) // (na * 4 - 4) * 2
        pos = [6] + sorted(size - 7 - i * step for i in range(na - 1))
        last = len(pos) - 1
        for i, px in enumerate(pos):
            for j, py in enumerate(pos):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        setf(px + dx, py + dy, max(abs(dx), abs(dy)) != 1)

    def draw_format(mask):
        d = mask  # level M's format bits are 00
        rem = d
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        f = (d << 10 | rem) ^ 0x5412
        b = lambda i: (f >> i) & 1 == 1
        for i in range(6):
            setf(8, i, b(i))
        setf(8, 7, b(6))
        setf(8, 8, b(7))
        setf(7, 8, b(8))
        for i in range(9, 15):
            setf(14 - i, 8, b(i))
        for i in range(8):
            setf(size - 1 - i, 8, b(i))
        for i in range(8, 15):
            setf(8, size - 15 + i, b(i))
        setf(8, size - 8, True)

    draw_format(0)
    if ver >= 7:
        rem = ver
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        v = ver << 12 | rem
        for i in range(18):
            dark = (v >> i) & 1 == 1
            a, b2 = size - 11 + i % 3, i // 3
            setf(a, b2, dark)
            setf(b2, a, dark)

    i = 0
    right = size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            for j in range(2):
                x = right - j
                y = size - 1 - vert if (right + 1) & 2 == 0 else vert
                if not fn[y][x] and i < len(codewords) * 8:
                    mod[y][x] = (codewords[i >> 3] >> (7 - (i & 7))) & 1 == 1
                    i += 1
        right -= 2

    masks = (lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
             lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
             lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
             lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0)

    def apply(m):
        for y in range(size):
            for x in range(size):
                if not fn[y][x] and masks[m](x, y):
                    mod[y][x] = not mod[y][x]

    def penalty():
        score = 0
        lines = [row for row in mod] + [[mod[y][x] for y in range(size)] for x in range(size)]
        finder = ("10111010000", "00001011101")
        for line in lines:
            run, prev = 0, None
            for c in line:
                if c == prev:
                    run += 1
                else:
                    if run >= 5:
                        score += run - 2
                    run, prev = 1, c
            if run >= 5:
                score += run - 2
            s = "".join("1" if c else "0" for c in line)
            for pat in finder:
                score += 40 * s.count(pat)
        for y in range(size - 1):
            for x in range(size - 1):
                c = mod[y][x]
                if c == mod[y][x + 1] == mod[y + 1][x] == mod[y + 1][x + 1]:
                    score += 3
        dark = sum(sum(r) for r in mod)
        total = size * size
        score += (abs(dark * 20 - total * 10) + total - 1) // total * 10 - 10 if dark * 20 != total * 10 else 0
        return score

    best, best_score = 0, None
    for m in range(8):
        apply(m)
        draw_format(m)
        s = penalty()
        if best_score is None or s < best_score:
            best, best_score = m, s
        apply(m)  # undo
    apply(best)
    draw_format(best)
    return mod


def qr_svg(text, dark="#000000", light="#ffffff"):
    """The QR code for text as an SVG, with the four-module quiet zone."""
    m = qr_matrix(text)
    n = len(m) + 8
    path = "".join("M%d %dh1v1h-1z" % (x + 4, y + 4) for y, row in enumerate(m) for x, c in enumerate(row) if c)
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">'
            '<rect width="%d" height="%d" fill="%s"/><path d="%s" fill="%s"/></svg>' % (n, n, n, n, light, path, dark))


# ---------------------------------------------------------------------- ssh

def supported(kind):
    try:
        out = subprocess.run([SSH, "-Q", kind], capture_output=True, text=True, timeout=5).stdout
        return set(out.split())
    except Exception:
        return set()


NEGOTIATE = re.compile(r"no matching (host key type|key exchange method|cipher|MAC) found\. Their offer: (\S+)")
OPTION_FOR = {
    "host key type": ("HostKeyAlgorithms", "key"),
    "key exchange method": ("KexAlgorithms", "kex"),
    "cipher": ("Ciphers", "cipher"),
    "MAC": ("MACs", "mac"),
}


def run_ssh(m, remote_cmd, timeout=25, stdin_data=None):
    """Run a command on the miner. Returns (ok, stdout, error message). stdin_data is fed to the command."""
    env = dict(os.environ)
    env.update({
        "SSH_ASKPASS": ASKPASS,
        "SSH_ASKPASS_REQUIRE": "force",
        "KDBOX_PASS": m.get("password", ""),
        "DISPLAY": env.get("DISPLAY", ":0"),
    })
    extra = ssh_extra.setdefault(m["id"], {})
    err = "unknown error"
    for _ in range(5):
        cmd = [
            SSH, "-p", str(m.get("port", 22)),
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "UserKnownHostsFile=" + key_file(m),
            # The key is kept per miner, not per address, so a box that moves
            # to a new IP is still recognised.
            "-o", "HostKeyAlias=kdbox-" + safe_id(m),
            "-o", "ConnectTimeout=8",
            "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "NumberOfPasswordPrompts=1",
            "-o", "LogLevel=ERROR",
        ]
        for opt, algos in extra.items():
            cmd += ["-o", "%s=+%s" % (opt, ",".join(sorted(algos)))]
        cmd += ["-l", m.get("user", "root"), "--", m["host"], remote_cmd]
        try:
            feed = {"stdin": subprocess.DEVNULL} if stdin_data is None else {"input": stdin_data}
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                               env=env, start_new_session=True, **feed)
        except subprocess.TimeoutExpired:
            return False, "", "Timed out talking to the miner"
        except OSError as e:
            return False, "", "Could not run ssh: %s" % e
        if p.returncode == 0 or "@@END" in p.stdout:
            return True, p.stdout, ""
        lines = (p.stderr or "").strip().splitlines()
        err = lines[-1] if lines else "ssh exited with code %d" % p.returncode
        # Old miner firmware often offers only legacy SSH algorithms. Enable
        # exactly what the miner offers (and this ssh supports), then retry.
        neg = NEGOTIATE.search(p.stderr or "")
        if neg:
            opt, kind = OPTION_FOR[neg.group(1)]
            usable = set(neg.group(2).split(",")) & supported(kind)
            new = usable - extra.get(opt, set())
            if new:
                extra.setdefault(opt, set()).update(new)
                continue
            return False, "", "This ssh shares no %s with the miner (%s)" % (neg.group(1), neg.group(2))
        break
    low = err.lower()
    if "permission denied" in low:
        err = "Login refused. Check the SSH user and password."
    elif "host key verification failed" in low or "remote host identification has changed" in low:
        err = ("The miner's SSH identity changed. If you reset or replaced this box, "
               "choose Edit, tick Forget saved SSH key, and save.")
    elif "timed out" in low or "no route" in low or "refused" in low or "unreachable" in low:
        err = "Miner unreachable at %s. If its IP changed, choose Edit and enter the new one." % m["host"]
    return False, "", err


# ------------------------------------------------------------------ convert

POOL_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
POOL_WORD_RE = re.compile(r"^[A-Za-z0-9._:@+-]{1,200}$")   # what the script accepts for the worker and password
PROBE_CMD = (
    'echo @@PROBE; [ "$(id -u)" = 0 ] && echo ROOT; '
    "[ -x /usr/bin/intminer ] && [ -x {rpc} ] && echo TOOLS; "
    "[ -s {d}/kd-video800.sh ] && [ -s {d}/kd-video800.json ] && echo CONVERTED; "
    "{{ pidof xminerd || pidof minerd; }} >/dev/null 2>&1 && echo STOCK; "
    "echo @@CFG; cat {d}/kd-video800.json 2>/dev/null; echo; "
    "echo @@END"
).format(rpc=RPC, d=D)
# Changes the pool of a converted box with the script's own commands: stop,
# install (which rewrites its settings from the four answers on stdin, and
# cannot start while stopped), then resume.
REPOOL_CMD = (
    # The script's watchdog looks every 5 seconds: give the old one time to see
    # the stop and leave, or it would record a fault after the restart.
    "sh {d}/kd-video800.sh stop >/dev/null 2>&1; sleep 8; rm -f {d}/kd-video800.fault; "
    "sh {d}/kd-video800.sh install >/dev/null 2>&1; rm -f {d}/kd-video800.fault; "
    "sh {d}/kd-video800.sh resume 2>&1; echo @@END"
).format(d=D)
POOL_CHECK_CMD = (
    "echo @@PID; pidof intminer; echo @@POOLS; {rpc} pools 127.0.0.1 4028 2>&1; echo @@END"
).format(rpc=RPC)
FIRMWARE_221_URL = ("https://github.com/goldshellminer/firmware/blob/master/KDA-Miner/Goldshell-KDBox/"
                    "firmware-Goldshell-KDBox-2.2.1.cpb")
FIRMWARE_221_SHA256 = "5984af95c4434f2b20987548560263eb0b361674309e541f881551dcca55e87d"
DOWNGRADE_HELP = (
    "Firmware 2.2.3 and 2.2.4 keep SSH locked, but the miner can be put back on 2.2.1: download "
    "firmware-Goldshell-KDBox-2.2.1.cpb from Goldshell (%s), open the miner's own page, unlock it, go to "
    "System, then Update, choose that file and press Update. Do not cut its power while it updates. When its "
    "page shows firmware 2.2.1, run this action again." % FIRMWARE_221_URL)


def saved_pool(probe):
    """The pool a converted box has saved, read from the probe output: (host, port, worker, password) or None."""
    try:
        text = probe.split("@@CFG", 1)[1].split("@@END", 1)[0]
        pool = json.loads(text)["pools"][0]
        host, _, port = str(pool["url"]).split("://", 1)[-1].rpartition(":")
        return host, int(port), str(pool.get("user", "")), str(pool.get("pass", ""))
    except (IndexError, KeyError, TypeError, ValueError):
        return None


def pool_answers(m, wait=75):
    """After a start, asks the miner whether its pool took the connection: "alive", "dead" or "unknown".

    The miner program gives up and exits when no pool answers, which can take a minute.
    """
    began = time.time()
    seen_dead = False
    while True:
        time.sleep(5)
        ok, out, _ = run_ssh(m, POOL_CHECK_CMD)
        age = time.time() - began
        if ok:
            pid, _, pools = out.partition("@@POOLS")
            low = pools.lower()
            if not pid.replace("@@PID", "").strip():
                return "dead"            # the miner program gave up
            seen_dead = bool(re.search(r"status\W+dead", low))
            # A pool reads as alive before its first try, so only believe it after a while.
            if age >= 15 and re.search(r"status\W+alive", low):
                return "alive"
        if age >= wait:
            return "dead" if seen_dead else "unknown"


def firmware_tuple(text):
    try:
        return tuple(int(x) for x in str(text).strip().split(".")[:3])
    except ValueError:
        return ()
COPY_CMD = (
    "mkdir -p {d} && cat > {d}/kd-video800.sh.new && "
    "[ \"$(tail -n 1 {d}/kd-video800.sh.new)\" = '# KD800_COMPLETE' ] && "
    "[ \"$(wc -c < {d}/kd-video800.sh.new)\" -eq %d ] && sh -n {d}/kd-video800.sh.new && "
    "chmod 700 {d}/kd-video800.sh.new && mv {d}/kd-video800.sh.new {d}/kd-video800.sh && echo @@COPIED; "
    "echo @@END"
).format(d=D)
INSTALL_CMD = "sh {d}/kd-video800.sh install 2>&1; echo @@END".format(d=D)
VERIFY_CMD = (
    "echo @@V; pidof intminer >/dev/null 2>&1 && echo RUNNING; "
    "echo @@FAULT; cat {d}/kd-video800.fault 2>/dev/null; echo @@END"
).format(d=D)


# Stock KD Box firmware 2.2.1 has an SSH server but switches it off at every
# start. This small boot file, written by Convert, starts it again and keeps it
# running, so the dashboard can still read the miner after a power cut.
KEEP_SSH_FILE = "/etc/init.d/S98crossbillssh"
KEEP_SSH_SCRIPT = """#!/bin/sh
# Written by Crossbill Mining Dashboard. Keeps the miner's own SSH server
# running. Delete this file to undo it.
[ "${1:-}" = start ] || exit 0
[ -x /usr/sbin/sshd ] || exit 0
(
 while :; do
  pidof sshd >/dev/null 2>&1 || /usr/sbin/sshd
  sleep 10
 done
) </dev/null >/dev/null 2>&1 &
exit 0
"""
KEEP_SSH_CMD = (
    "[ -x /usr/sbin/sshd ] || {{ echo @@NOSSHD; echo @@END; exit 0; }}; "
    "cat > {f}.new && [ \"$(wc -c < {f}.new)\" -eq %d ] && sh -n {f}.new && chmod 700 {f}.new && "
    "{{ cmp -s {f}.new {f} && rm -f {f}.new && echo @@SAME || {{ mv {f}.new {f} && echo @@KEPT; }}; }}; "
    "[ -e /tmp/crossbill-ssh.on ] || {{ : > /tmp/crossbill-ssh.on; sh {f} start; }}; "
    "echo @@END"
).format(f=KEEP_SSH_FILE)


def port_open(host, port, timeout=3):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def open_ssh_by_page(m, web_password, wait=75):
    """Asks the miner's own page to start its SSH server, as firmware 2.2.1 needs. Returns an error, or None.

    A converted box freezes that page about 90 seconds after it starts, so this
    waits a while for the page to come up: long enough to catch a box that is
    switched off and on while this runs.
    """
    from urllib.parse import quote
    web = {"host": m["host"]}
    info, end = None, time.time() + wait
    while True:
        try:
            info = gs_http(web, "/mcb/status", timeout=3)
            break
        except (OSError, ValueError):
            if time.time() >= end:
                break
            time.sleep(2)
    if not isinstance(info, dict):
        return ("No answer from %s, over SSH or from the miner's own page. Check the address. If this box is "
                "already converted, its page only answers in the first minute after it is switched on: "
                "start this action, then switch the miner off and on right away." % m["host"])
    model = str(info.get("model", ""))
    if "kdbox" not in model.lower().replace("-", "").replace(" ", "") or "pro" in model.lower() or "ii" in model.lower():
        return ("The miner at %s says it is a %s. Only the original KD Box can be converted. Nothing was changed."
                % (m["host"], model or "different model"))
    if firmware_tuple(info.get("firmware")) >= (2, 2, 3):
        return ("This KD Box is on firmware %s, and SSH is switched off. %s Nothing was changed."
                % (info.get("firmware"), DOWNGRADE_HELP))
    password = web_password or FACTORY_WEB_PASSWORD
    sealed = aes128_cbc_zero(b"!" * 16, password.encode()).hex()
    token = None
    for query in ("password=%s" % quote(password, safe=""),
                  "password=%s&cipher=true" % sealed,
                  "password=%s&cipher=false" % quote(password, safe="")):
        try:
            r = gs_http(web, "/user/login?username=admin&" + query)
        except (OSError, ValueError):
            continue
        token = r.get("JWT Token") if isinstance(r, dict) else None
        if token:
            break
    if not token:
        return ("SSH is switched off on this miner (firmware %s), and its page refused the dashboard password%s. "
                "Enter the password you use to unlock the miner's own page, and run this again. Nothing was changed."
                % (info.get("firmware", "?"), "" if web_password else " " + FACTORY_WEB_PASSWORD))
    for auth in ("Bearer " + token, token):
        try:
            gs_http(web, "/mcb/protect", token=auth, body={})
            break
        except (OSError, ValueError):
            continue
    end = time.time() + 20
    while time.time() < end:
        if port_open(m["host"], m.get("port", 22)):
            return None
        time.sleep(2)
    return ("The miner's page (firmware %s) took the request, but SSH did not start. %s Nothing was changed."
            % (info.get("firmware", "?"), DOWNGRADE_HELP))


def script_from_gist(text):
    """The gist is a paste-in wrapper around the script. Returns the script inside it."""
    lines = text.replace("\r\n", "\n").split("\n")
    try:
        a = next(i for i, x in enumerate(lines) if x.startswith("cat > ") and x.endswith("<<'KD800_END'"))
        b = lines.index("KD800_END", a)
    except (StopIteration, ValueError):
        return text
    return "\n".join(lines[a + 1:b]) + "\n"


def fetch_script():
    """Returns (script text, error). Downloaded once, kept in the data folder, checked against SCRIPT_SHA256 each time."""
    def good(text):
        return hashlib.sha256(text.encode()).hexdigest() == SCRIPT_SHA256
    try:
        with open(SCRIPT_FILE, encoding="utf-8") as f:
            cached = f.read()
        if good(cached):
            return cached, None
    except (OSError, ValueError):
        pass
    try:
        req = urllib.request.Request(SCRIPT_URL, headers={"User-Agent": "kdbox-dashboard/" + VERSION})
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read(200000).decode("utf-8")
    except Exception as e:
        return None, ("Could not download the conversion script (%s). This needs internet access once. "
                      "The script is at %s" % (e, SCRIPT_PAGE))
    text = script_from_gist(raw)
    if not good(text):
        return None, ("The conversion script at the gist is not the revision this version was tested with, "
                      "so nothing was sent to the miner. Update the dashboard, or see %s" % SCRIPT_PAGE)
    try:
        ensure_data_dir()
        fd = os.open(SCRIPT_FILE + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(SCRIPT_FILE + ".new", SCRIPT_FILE)
    except OSError:
        pass  # the copy is only a cache
    return text, None


def clean_conversion(body):
    """Returns (fields, error) for a conversion request."""
    fields, err = clean_miner(dict(body, kind="kdbox"))
    if err:
        return None, err
    pool_host = str(body.get("pool_host", "")).strip()
    if pool_host.lower().startswith("stratum+tcp://"):
        pool_host = pool_host[len("stratum+tcp://"):]
    pool_port = body.get("pool_port")
    if ":" in pool_host and not pool_port:
        pool_host, _, pool_port = pool_host.rpartition(":")
    if not POOL_HOST_RE.match(pool_host):
        return None, "Enter the pool's address, for example 192.168.1.20 (letters, digits, dots and dashes)"
    try:
        pool_port = int(pool_port)
    except (TypeError, ValueError):
        pool_port = 0
    if not 1 <= pool_port <= 65535:
        return None, "The pool port must be a number from 1 to 65535"
    worker = str(body.get("worker", "")).strip()
    if not POOL_WORD_RE.match(worker):
        return None, ("The worker can hold letters, digits and . _ : @ + - with no spaces, "
                      "for example your payout address, a dot, and a label: bc1q...xyz.KDbox1")
    pool_pass = str(body.get("pool_pass", "")).strip() or "x"
    if not POOL_WORD_RE.match(pool_pass):
        return None, "The pool password can hold letters, digits and . _ : @ + - with no spaces"
    fields.update(pool_host=pool_host, pool_port=pool_port, worker=worker, pool_pass=pool_pass,
                  web_password=str(body.get("web_password", "")).strip())
    return fields, None


def convert_kdbox(body):
    """Converts an original KD Box to BLAKE2b with kd-video800.sh and adds it to the dashboard.

    Returns {"ok", "message", "steps"}. A box that is already converted is only added.
    Nothing is written to the miner unless it has the stock miner tools and the script passed its checks.
    """
    steps = []

    def done(ok, message):
        return {"ok": ok, "message": message, "steps": steps}

    fields, err = clean_conversion(body)
    if err:
        return done(False, err)
    pool = {k: fields.pop(k) for k in ("pool_host", "pool_port", "worker", "pool_pass")}
    web_password = fields.pop("web_password")
    load_miners()
    known = next((x for x in miners if x.get("kind", "kdbox") == "kdbox" and x["host"] == fields["host"]), None)
    if DEMO:
        return done(True, "Demo mode: nothing was sent to a miner.")

    given = fields.get("password", "")
    if known:
        # Already on the dashboard: keep its entry, and use its saved password unless a new one was typed.
        m = dict(known)
        saved = known.get("password", "")
        tries = [given] if given else ([saved] if saved else []) + [x for x in FACTORY_PASSWORDS if x != saved]
    else:
        m = dict(fields, id=secrets.token_hex(4))
        tries = [given] if given else list(FACTORY_PASSWORDS)

    def sign_in():
        out = err = ""
        for password in tries:
            m["password"] = password
            ok, out, err = run_ssh(m, PROBE_CMD)
            if ok:
                return out, ""
            if not err.startswith("Login refused"):
                break
        return None, err

    probe, err = sign_in()
    if probe is None and err.startswith("Miner unreachable"):
        # No SSH answer. Firmware 2.2.1 keeps SSH off until the miner's own page starts it.
        problem = open_ssh_by_page(m, web_password)
        if problem:
            if not known:
                forget_key(m)
            return done(False, problem)
        steps.append("SSH was switched off: started it through the miner's own page")
        probe, err = sign_in()
    if probe is None:
        if not known:
            forget_key(m)
        if err.startswith("Login refused"):
            return done(False, "The miner refused the SSH password. " + (
                "Check it and run this again." if given else
                "Neither factory password (%s) worked, so this box has its own: enter it and run this again."
                % " or ".join(FACTORY_PASSWORDS)))
        if err.startswith("Miner unreachable"):
            return done(False, "No SSH answer from %s. Check the address. If the miner's own page opens there in a "
                        "browser, its firmware has SSH locked and this conversion can't be used on it." % m["host"])
        return done(False, err)
    steps.append("Signed in over SSH as %s%s" % (
        m["user"], " with the factory password " + m["password"] if not given and not known else ""))
    flags = set(probe.split())
    if "ROOT" not in flags or "TOOLS" not in flags:
        if not known:
            forget_key(m)
        return done(False, "This doesn't look like an original KD Box with root SSH: the stock miner tools "
                    "(/usr/bin/intminer) are missing. The KD Box Pro and KD Box II can't be converted. "
                    "Nothing was changed on the miner.")

    def add():
        with lock:
            load_miners()
            for i, x in enumerate(miners):
                if x["id"] == m["id"]:
                    miners[i] = m   # already listed: only its working password is saved
                    break
            else:
                miners.append(m)
                steps.append("Added to the dashboard as %s" % m["name"])
            save_miners()
        wake.set()

    def keep_ssh():
        ok, out, _ = run_ssh(m, KEEP_SSH_CMD % len(KEEP_SSH_SCRIPT.encode()), stdin_data=KEEP_SSH_SCRIPT)
        if ok and ("@@KEPT" in out or "@@SAME" in out):
            steps.append("SSH is set to stay on after a reboot (%s on the miner)" % KEEP_SSH_FILE)
            return True
        steps.append("Could not set SSH to stay on after a reboot: if the miner drops off the dashboard "
                     "after a power cut, run this action again")
        return False

    answers = "%s\n%d\n%s\n%s\n" % (pool["pool_host"], pool["pool_port"], pool["worker"], pool["pool_pass"])
    wanted = (pool["pool_host"], pool["pool_port"], pool["worker"], pool["pool_pass"])
    pool_text = "stratum+tcp://%s:%d, worker %s" % wanted[:3]
    bad_pool = ("its pool at %s:%d did not accept the miner's connection, so it is not mining. Check the pool "
                "address and port (for a Datum gateway, its stratum port and not its web page's port), then run "
                "this action again with the right details: it updates the pool." % wanted[:2])

    def make_room():
        """Frees the miner's storage of old log, and returns an error if there is still no room to write."""
        ok, out, _ = run_ssh(m, MAKE_ROOM_CMD)
        try:
            free_kb = int(out.split("@@FREE", 1)[1].split()[3])
        except (IndexError, ValueError):
            return None   # could not read it: carry on, the writes are checked anyway
        if free_kb < 200:
            return ("The miner's storage is full (%d KB free), so nothing can be saved on it. Nothing was changed. "
                    "Restart the miner and run this again; if it stays full, reload its firmware from its own "
                    "Update page." % free_kb)
        return None

    if "CONVERTED" in flags:
        saved = saved_pool(probe)
        if saved is None or saved == wanted:
            steps.append("Already converted: its script and pool settings were left as they are")
            keep_ssh()
            add()
            return done(True, "%s was already converted, so its mining setup was not touched. It is on the "
                        "dashboard, and its SSH access was checked." % m["name"])
        # Converted, but with other pool details than the ones given: change them.
        problem = make_room()
        if problem:
            return done(False, problem)
        keep_ssh()
        add()
        ok, out, err = run_ssh(m, REPOOL_CMD, timeout=90, stdin_data=answers)
        _, again, _ = run_ssh(m, PROBE_CMD)
        if saved_pool(again) != wanted:
            return done(False, "The pool on %s could not be changed (%s). Its card on the dashboard shows its state."
                        % (m["name"], (out.replace("@@END", "").strip().splitlines() or [err or "no answer"])[-1]))
        steps.append("Pool changed from stratum+tcp://%s:%d, worker %s" % saved[:3])
        steps.append("to %s" % pool_text)
        state = pool_answers(m)
        if state == "dead":
            return done(False, "%s has the new pool saved, but %s" % (m["name"], bad_pool))
        steps.append("Mining restarted" + (", and the pool accepted the connection" if state == "alive" else
                                           ": the pool has not answered yet, so watch its card"))
        return done(True, "%s now mines to %s. Hashrate takes about two minutes to show." % (m["name"], pool_text))
    if "STOCK" not in flags:
        if not known:
            forget_key(m)
        return done(False, "The miner's stock controller isn't running, and the script needs it. Restart the "
                    "miner, wait two minutes, and run this again. Nothing was changed on the miner.")

    problem = make_room()
    if problem:
        if not known:
            forget_key(m)
        return done(False, problem)
    script, err = fetch_script()
    if err:
        if not known:
            forget_key(m)
        return done(False, err)
    steps.append("Got kd-video800.sh by Mining Degen and checked it")
    ok, out, err = run_ssh(m, COPY_CMD % len(script.encode()), timeout=40, stdin_data=script)
    if not ok or "@@COPIED" not in out:
        if not known:
            forget_key(m)
        return done(False, "The script didn't arrive on the miner whole, so it was not installed and the miner "
                    "is unchanged. %s" % (err or "Run this again."))
    steps.append("Copied the script to %s on the miner" % D)

    ok, out, err = run_ssh(m, INSTALL_CMD, timeout=90, stdin_data=answers)
    said = out.replace("@@END", "").strip()
    launched = "800 clock launched" in said or "Miner already running" in said
    _, check, _ = run_ssh(m, VERIFY_CMD)
    running = "RUNNING" in check.split("@@FAULT")[0]
    fault = check.split("@@FAULT")[-1].replace("@@END", "").strip() if "@@FAULT" in check else ""
    if not (launched or running) or fault:
        keep_ssh()
        add()
        tail = fault or (said.splitlines()[-1] if said else err) or "no answer"
        return done(False, "The script was installed but the miner did not start: %s. It is on the dashboard, "
                    "where its card shows the state and has Resume and Clear fault." % tail)
    steps.append("Ran its installer: pool %s" % pool_text)
    keep_ssh()
    add()
    state = pool_answers(m)
    if state == "dead":
        return done(False, "%s is converted and on the dashboard, but %s" % (m["name"], bad_pool))
    steps.append("BLAKE2b mining started%s, and it will start again by itself after a reboot" % (
        " and the pool accepted the connection" if state == "alive" else ""))
    return done(True, "%s is converted and mining. Hashrate takes about two minutes to show, and settles near "
                "760 GH/s. Check its temperature on the dashboard for the first hour." % m["name"])


# ------------------------------------------------------------------ parsing

def split_sections(text):
    sections, name = {}, None
    for line in text.splitlines():
        if line.startswith("@@"):
            name = line[2:].strip()
            sections[name] = []
        elif name:
            sections[name].append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


def parse_kv(text):
    """Tolerant parser for intminer-rpc output. Handles both 'Key=Value,Key=Value'
    and '[Key] => Value' styles. Returns {normalized key: [values...]}."""
    out = {}
    for tok in re.split(r"[,\n|]", text):
        if "=>" in tok:
            k, v = tok.split("=>", 1)
        elif "=" in tok:
            k, v = tok.split("=", 1)
        else:
            continue
        k = k.lower()
        k = re.sub(r"^.*\[", "", k)
        k = re.sub(r"\].*$", "", k)
        k = re.sub(r"\s+", "", k)
        v = v.strip()
        if k:
            out.setdefault(k, []).append(v)
    return out


def num(v):
    m = re.match(r"-?[0-9]+(?:\.[0-9]+)?", v or "")
    return float(m.group(0)) if m else None


UNIT_TO_GH = {"": 1e-9, "k": 1e-6, "m": 1e-3, "g": 1.0, "t": 1e3}


def hashrates(kv):
    """Find hashrate fields such as 'MHS av', 'GHS 5s'. Returns (now, average) in GH/s."""
    found = {}
    for k, vals in kv.items():
        m = re.match(r"^([kmgt]?)hs(.*)$", k)
        if not m:
            continue
        n = num(vals[0])
        if n is None:
            continue
        found[m.group(2)] = n * UNIT_TO_GH[m.group(1)]
    avg = None
    for s in ("av", "avg", "average"):
        if s in found:
            avg = found[s]
            break
    now = None
    for s in ("5s", "10s", "30s", "1m", "rt", "cur", "5m", "15m"):
        if s in found:
            now = found[s]
            break
    if now is None:
        rest = [v for s, v in found.items() if s not in ("av", "avg", "average")]
        now = rest[0] if rest else avg
    return now, avg


def first(kv, *keys):
    for k in keys:
        if k in kv:
            n = num(kv[k][0])
            if n is not None:
                return n
    return None


def build_status(text):
    s = split_sections(text)
    summary = parse_kv(s.get("SUMMARY", ""))
    devs = parse_kv(s.get("DEVS", ""))
    now, avg = hashrates(summary)
    if now is None and avg is None:
        now, avg = hashrates(devs)

    temps = []
    for k in sorted(devs):
        if k.startswith("tstemp") or re.match(r"^temp(erature)?\d*$", k):
            temps += [n for n in (num(v) for v in devs[k]) if n is not None and n > 0]
    fans = []
    for k in sorted(devs):
        if re.match(r"^fan\d+$", k):
            fans += [n for n in (num(v) for v in devs[k]) if n is not None]

    pool, worker = "", ""
    try:
        cfg = json.loads(s.get("CFG", "") or "{}")
        p0 = (cfg.get("pools") or [{}])[0]
        pool, worker = p0.get("url", ""), p0.get("user", "")
    except (ValueError, AttributeError):
        pass

    fault = s.get("FAULT", "").strip()
    disabled = "yes" in s.get("OFF", "")
    running = bool(summary)
    if fault:
        state = "fault"
    elif disabled:
        state = "stopped"
    elif running:
        state = "mining"
    else:
        state = "idle"

    return {
        "state": state,
        "fault": fault,
        "hash_now": now if running else None,
        "hash_avg": avg if running else None,
        "accepted": first(summary, "accepted"),
        "rejected": first(summary, "rejected"),
        "hw_errors": first(summary, "hardwareerrors", "hwerrors", "hw"),
        "elapsed": first(summary, "elapsed"),
        "temps": temps,
        "fans": fans,
        "overheat": first(devs, "overheat"),
        "pool": pool,
        "worker": worker,
        "log": s.get("LOG", "").strip(),
        "raw": (s.get("SUMMARY", "") + "\n" + s.get("DEVS", "")).strip(),
    }


# ---------------------------------------------------- goldshell stock firmware
# Goldshell's own firmware answers on port 80 (the API its web page uses) and on
# 4028 (the miner program's API). Readings need no sign-in. Changing the power
# plan needs a token from /user/login with the miner's dashboard password.

_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def gs_http(m, path, token=None, body=None, timeout=8):
    """One call of the miner's web API. token is the whole Authorization value. Returns the parsed JSON, or raises OSError/ValueError."""
    host = m["host"]
    port = int(m.get("port") or 80)
    url = "http://%s%s%s" % (host, "" if port == 80 else ":%d" % port, path)
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = token
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="PUT" if body is not None else "GET")
    with _NO_PROXY.open(req, timeout=timeout) as r:
        raw = r.read(1 << 20)
    return json.loads(raw.decode("utf-8", "replace") or "null")


def gs_rpc(host, command, timeout=5):
    """The miner program's API on 4028. Returns the parsed JSON, or None."""
    try:
        with socket.create_connection((host, 4028), timeout=timeout) as c:
            c.settimeout(timeout)
            c.sendall(json.dumps({"command": command}).encode())
            chunks = []
            while True:
                b = c.recv(65536)
                if not b:
                    break
                chunks.append(b)
        return json.loads(b"".join(chunks).rstrip(b"\x00").decode("utf-8", "replace"))
    except (OSError, ValueError):
        return None


def _floats(text):
    return [float(x) for x in re.findall(r"-?\d+(?:\.\d+)?", str(text or ""))]


def gs_plan(setting):
    """(modes for the algorithm in use, the mode selected) from /mcb/setting. A mode is {level, info}."""
    if not isinstance(setting, dict):
        return [], None
    plans = setting.get("powerplans") or []
    modes = []
    for plan in plans:
        if isinstance(plan, dict) and plan.get("algo") == setting.get("algoname"):
            modes = [x for x in plan.get("mode") or [] if isinstance(x, dict)]
    if not modes and plans and isinstance(plans[0], dict):
        modes = [x for x in plans[0].get("mode") or [] if isinstance(x, dict)]
    sel = setting.get("select")
    # "select" is the mode's position in the list, as the miner's own page sets it
    current = None
    if isinstance(sel, int) and not isinstance(sel, bool) and 0 <= sel < len(modes):
        current = modes[sel]
    if current is None:
        current = next((x for x in modes if x.get("level") == sel), None)
    return modes, current


def gs_is_idle(mode):
    return bool(mode) and re.match(r"^\s*0\s*MHz", str(mode.get("info", ""))) is not None


def gs_status(m):
    try:
        devs = gs_http(m, "/mcb/cgminer?cgminercmd=devs")
    except urllib.error.HTTPError as e:
        return {"state": "offline", "error": "The miner's web API answered with HTTP %d. Is this a Goldshell on stock firmware?" % e.code}
    except (OSError, ValueError) as e:
        return {"state": "offline", "error": "No answer from the miner's web page at %s (%s)" % (m["host"], getattr(e, "reason", e))}
    boards = [b for b in (devs.get("data") if isinstance(devs, dict) else None) or [] if isinstance(b, dict)]

    def opt(path):
        try:
            return gs_http(m, path)
        except (OSError, ValueError):
            return None

    setting, pools, info = opt("/mcb/setting"), opt("/mcb/pools"), opt("/mcb/status")
    modes, current = gs_plan(setting)
    def num(v):  # this API sends numbers as numbers
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None

    now = sum(num(b.get("hashrate")) or 0 for b in boards) / 1000.0   # MH/s to GH/s
    avg = sum(num(b.get("av_hashrate")) or 0 for b in boards) / 1000.0
    temps = [t for b in boards for t in _floats(b.get("temp")) if t > 0]
    fans = [f for b in boards for f in _floats(b.get("fanspeed"))]

    elapsed = None
    rpc = gs_rpc(m["host"], "summary")
    try:
        elapsed = num(rpc["SUMMARY"][0]["Elapsed"])
    except (TypeError, KeyError, IndexError):
        times = [num(b.get("time")) for b in boards if num(b.get("time")) is not None]
        elapsed = max(times) if times else None

    pool, worker = "", ""
    if isinstance(pools, list):
        p0 = next((x for x in pools if isinstance(x, dict) and x.get("active")), None) or next((x for x in pools if isinstance(x, dict)), {})
        pool, worker = str(p0.get("url", "")), str(p0.get("user", ""))

    if gs_is_idle(current):
        state = "stopped"
    elif now > 0:
        state = "mining"
    else:
        state = "idle"
    limits = [x for x in (setting or {}).get("temp_targets") or [] if isinstance(x, (int, float))] if isinstance(setting, dict) else []
    total = lambda key: sum(num(b.get(key)) or 0 for b in boards) if boards else None
    return {
        "state": state, "fault": "",
        "hash_now": now if state == "mining" else None,
        "hash_avg": avg if state == "mining" else None,
        "accepted": total("accepted"), "rejected": total("rejected"), "hw_errors": total("hwerrors"),
        "elapsed": elapsed, "temps": temps, "fans": fans, "overheat": 0,
        "pool": pool, "worker": worker,
        "model": str((info or {}).get("model", "")) if isinstance(info, dict) else "",
        "firmware": str((info or {}).get("firmware", "")) if isinstance(info, dict) else "",
        "algo": str((setting or {}).get("algoname", "")) if isinstance(setting, dict) else "",
        "plan": str((current or {}).get("info", "")),
        "hot_at": max(limits) if limits else 80,
        "controls": bool(m.get("password")) and any(gs_is_idle(x) for x in modes),
        "log": "",
        "raw": json.dumps(boards, indent=1, ensure_ascii=False),  # never the pools: they hold the pool password
    }


# AES-128, encryption only, for the miner's sign-in: its own page sends the password as
# AES-CBC under a fixed key, a zero IV and zero padding, in hex. Standard library has no AES.
def _aes_sbox():
    box, p, q = [0] * 256, 1, 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ (q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4)
        box[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    box[0] = 0x63
    return box


_SBOX = _aes_sbox()


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def aes128_cbc_zero(key, data):
    """AES-128-CBC of data under key, with a zero IV and zero padding."""
    assert len(key) == 16
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = list(words[i - 1])
        if i % 4 == 0:
            t = [_SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        words.append([a ^ b for a, b in zip(words[i - 4], t)])
    keys = [sum(words[r * 4:r * 4 + 4], []) for r in range(11)]
    data = bytes(data) + b"\x00" * (-len(data) % 16)
    out, prev = b"", bytes(16)
    for off in range(0, len(data), 16):
        st = [a ^ b ^ k for a, b, k in zip(data[off:off + 16], prev, keys[0])]
        for rnd in range(1, 11):
            st = [_SBOX[b] for b in st]
            st = [st[(i + 4 * (i % 4)) % 16] for i in range(16)]  # shift rows (column-major state)
            if rnd < 10:
                mixed = []
                for c in range(0, 16, 4):
                    a = st[c:c + 4]
                    x = a[0] ^ a[1] ^ a[2] ^ a[3]
                    mixed += [a[i] ^ x ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
                st = mixed
            st = [a ^ k for a, k in zip(st, keys[rnd])]
        prev = bytes(st)
        out += prev
    return out


def gs_login(m):
    """A token for the miner's web API, from its dashboard password, signed in as the miner's own page does."""
    from urllib.parse import quote
    user = quote(m.get("user") or "admin", safe="")
    password = m.get("password", "")
    sealed = aes128_cbc_zero(b"!" * 16, password.encode()).hex()
    refused = False
    # The page's way first (the password encrypted); older firmware takes it in clear
    for query in ("username=%s&password=%s&cipher=true" % (user, sealed),
                  "username=%s&password=%s&cipher=false" % (user, quote(password, safe=""))):
        try:
            r = gs_http(m, "/user/login?" + query)
        except urllib.error.HTTPError:
            refused = True  # this firmware answers a wrong password with HTTP 500
            continue
        except (OSError, ValueError) as e:
            raise RuntimeError("The miner didn't answer the sign-in (%s)" % getattr(e, "reason", e))
        token = r.get("JWT Token") if isinstance(r, dict) else None
        if token:
            return token
        refused = True
    raise RuntimeError("The miner didn't accept its dashboard password. Edit the miner here and enter the password you use on the miner's own page.")


def gs_action(m, action):
    """Stop or resume a stock Goldshell by switching between its idle power plan and its mining one."""
    if action not in ("stop", "resume"):
        return False, "", "This miner runs Goldshell's own firmware, which handles its own safety stops."
    if not m.get("password"):
        return False, "", "Stop and Resume need the miner's dashboard password. Edit the miner here and enter it."
    try:
        jwt = gs_login(m)
        token = "Bearer " + jwt
        setting = gs_http(m, "/mcb/setting", token=token)
        modes, current = gs_plan(setting)
        idle = next((x for x in modes if gs_is_idle(x)), None)
        work = next((x for x in sorted(modes, key=lambda x: x.get("level", 0)) if not gs_is_idle(x)), None)
        target = idle if action == "stop" else work
        if target is None:
            return False, "", "This miner's firmware has no %s power plan to switch to." % ("idle" if action == "stop" else "mining")
        if current is target:
            return True, "Already %s." % ("stopped" if action == "stop" else "mining"), ""
        # As the miner's own page saves it: the whole settings block, with the plan's position in "select"
        body = dict(setting, select=modes.index(target), manual=False)
        try:
            gs_http(m, "/mcb/setting", token=token, body=body, timeout=20)
        except urllib.error.HTTPError as e:
            if e.code not in (401, 403):
                raise
            token = jwt  # firmware that takes the token without the Bearer prefix
            gs_http(m, "/mcb/setting", token=token, body=body, timeout=20)
        except ValueError:
            pass  # an answer that isn't JSON: the read-back below decides
        for _ in range(5):
            time.sleep(2)
            _, after = gs_plan(gs_http(m, "/mcb/setting", token=token))
            if after is not None and gs_is_idle(after) == (action == "stop"):
                return True, "Power plan set to: %s" % after.get("info", ""), ""
        return False, "", "The miner took the request but didn't change its power plan. Use the miner's own page, and tell us its firmware version."
    except RuntimeError as e:
        return False, "", str(e)
    except urllib.error.HTTPError as e:
        return False, "", "The miner refused the change (HTTP %d)." % e.code
    except (OSError, ValueError) as e:
        return False, "", "The miner didn't answer (%s)." % getattr(e, "reason", e)


# --------------------------------------------------------------------- demo

def demo_status(m):
    t = time.time()
    if m.get("kind") == "goldshell":
        return {
            "state": "mining", "fault": "", "hash_now": 520 + random.uniform(-15, 15), "hash_avg": 512,
            "accepted": int(t % 100000 / 5), "rejected": int(t % 100000 / 700), "hw_errors": 0,
            "elapsed": int(t % 400000), "temps": [70 + random.uniform(-1, 2)], "fans": [1200, 1140],
            "overheat": 0, "pool": "stratum+tcp://192.168.1.50:23336", "worker": "bc1qexampleaddress.hsbox",
            "model": "Goldshell-HSBox", "firmware": "2.2.6", "algo": "blake2b(SC)",
            "plan": "850 MHz 0.44 V 50 RPM 50 RPM", "hot_at": 80, "controls": True, "log": "", "raw": "demo",
        }
    base = 750 + 40 * random.random() + 10 * (sum(map(ord, m["id"])) % 3)
    return {
        "state": "mining", "fault": "",
        "hash_now": base + random.uniform(-30, 30), "hash_avg": base,
        "accepted": int(t % 100000 / 7), "rejected": int(t % 100000 / 900),
        "hw_errors": int(t % 100000 / 3000), "elapsed": int(t % 86400),
        "temps": [59 + random.uniform(-1, 2)] * 4 + [45, 45],
        "fans": [4560 + random.randint(-60, 60)] * 2 + [4620, 4620],
        "overheat": 0, "pool": "stratum+tcp://192.168.1.50:23336",
        "worker": "bc1qexampleaddress.KD1", "log": "demo mode: no miner is being contacted",
        "raw": "demo",
    }


# ------------------------------------------------------------------ polling

def poll_one(m):
    if DEMO:
        st = demo_status(m)
    elif m.get("kind") == "goldshell":
        st = gs_status(m)
    else:
        ok, out, err = run_ssh(m, STATUS_CMD)
        st = build_status(out) if ok else {"state": "offline", "error": err}
    st["checked"] = time.time()
    with lock:
        if not any(x["id"] == m["id"] for x in miners):
            return  # removed while polling
        latest[m["id"]] = st
        h = history.setdefault(m["id"], deque(maxlen=HISTORY_POINTS))
        h.append([int(st["checked"]), round(st.get("hash_now") or 0, 1)])


def poller():
    while True:
        reload_miners_if_changed()
        with lock:
            todo = [dict(m) for m in miners]
        threads = [threading.Thread(target=poll_one, args=(m,), daemon=True) for m in todo]
        for t in threads:
            t.start()
        for t in threads:
            t.join(40)
        wake.wait(POLL_SECONDS)
        wake.clear()


def snapshot():
    with lock:
        return {
            "demo": DEMO,
            "poll": POLL_SECONDS,
            "auth": auth_required(),
            "version": VERSION,
            "miners": [{
                "id": m["id"], "name": m["name"], "host": m["host"], "kind": m.get("kind", "kdbox"),
                "port": m.get("port", 22), "user": m.get("user", "root"), "has_password": bool(m.get("password")),
                "status": latest.get(m["id"], {"state": "pending"}),
                "history": list(history.get(m["id"], [])),
            } for m in miners],
        }


def summary():
    """Totals for the StartOS health checks."""
    with lock:
        items = [(m["name"], latest.get(m["id"], {"state": "pending"})) for m in miners]
    out = {"miners": len(items), "mining": 0, "pending": 0, "hashrate_ghs": 0.0,
           "fault": [], "offline": [], "idle": [], "stopped": [],
           "hottest_c": None, "hottest_miner": ""}
    for name, st in items:
        state = st.get("state", "pending")
        if state == "mining":
            out["mining"] += 1
            out["hashrate_ghs"] += st.get("hash_now") or 0
        elif state == "pending":
            out["pending"] += 1
        elif state in ("fault", "offline", "idle", "stopped"):
            out[state].append(name)
        temps = st.get("temps") or []
        if temps and (out["hottest_c"] is None or max(temps) > out["hottest_c"]):
            out["hottest_c"] = round(max(temps), 1)
            out["hottest_miner"] = name
    out["hashrate_ghs"] = round(out["hashrate_ghs"], 1)
    return out


# ------------------------------------------------------------- validation

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}$")


def clean_miner(body, existing=None):
    """Returns (fields, error). On edit, a blank password keeps the old one, and the kind of miner stays."""
    host = str(body.get("host", "")).strip()
    if not HOST_RE.match(host):
        return None, "Enter the miner's IP address, for example 192.168.1.87"
    kind = existing.get("kind", "kdbox") if existing else str(body.get("kind") or "kdbox")
    if kind not in ("kdbox", "goldshell"):
        return None, "Choose the kind of miner"
    if kind == "goldshell":
        password = str(body.get("password", ""))
        if len(password) > 200:
            return None, "That password is too long"
        name = str(body.get("name", "")).strip()[:40] or "Miner " + host
        fields = {"kind": kind, "name": name, "host": host, "port": 80, "user": "admin"}
        if password or existing is None:
            fields["password"] = password
        return fields, None
    try:
        port = int(body.get("port") or 22)
    except (TypeError, ValueError):
        port = 0
    if not 1 <= port <= 65535:
        return None, "The SSH port must be a number from 1 to 65535"
    user = str(body.get("user", "")).strip() or "root"
    if not USER_RE.match(user):
        return None, "The SSH user can hold letters, digits, dots, dashes and underscores"
    password = str(body.get("password", ""))
    if len(password) > 200:
        return None, "That SSH password is too long"
    name = str(body.get("name", "")).strip()[:40] or "KD Box " + host
    fields = {"kind": "kdbox", "name": name, "host": host, "port": port, "user": user}
    if password or existing is None:
        fields["password"] = password
    return fields, None


def run_action(miner_id, action):
    """Stop, resume or clear a safety stop on one miner. Returns (http status, answer)."""
    with lock:
        m = next((dict(x) for x in miners if x["id"] == miner_id), None)
    cmd = ACTIONS.get(action)
    if not m or not cmd:
        return 400, {"error": "unknown miner or action"}
    if DEMO:
        return 200, {"ok": True, "output": "demo mode: nothing was sent"}
    if m.get("kind") == "goldshell":
        ok, out, err = gs_action(m, action)
        wake.set()
        return 200, {"ok": ok, "output": out, "error": err}
    ok, out, err = run_ssh(m, cmd + "; echo @@END", timeout=30)
    wake.set()
    return 200, {"ok": ok, "output": out.replace("@@END", "").strip(), "error": err}


def crossbill_status():
    """What Crossbill's Mining tab shows: the totals and each miner, without SSH details or raw output."""
    keep = ("state", "fault", "error", "hash_now", "hash_avg", "accepted", "rejected", "hw_errors",
            "elapsed", "temps", "fans", "pool", "worker", "checked", "model", "firmware", "algo", "hot_at", "controls")
    with lock:
        items = [{
            "id": m["id"], "name": m["name"], "host": m["host"], "kind": m.get("kind", "kdbox"),
            "status": {k: v for k, v in latest.get(m["id"], {"state": "pending"}).items() if k in keep},
            "history": list(history.get(m["id"], []))[-60:],
        } for m in miners]
    return {"version": VERSION, "demo": DEMO, "poll": POLL_SECONDS, "summary": summary(), "miners": items}


# ---------------------------------------------------------------------- web

class Handler(BaseHTTPRequestHandler):
    server_version = "kdbox-dashboard/" + VERSION
    sys_version = ""

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json", headers=None):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if ctype.startswith("text/html"):
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def json(self, code, obj):
        self.send(code, json.dumps(obj))

    def redirect(self, where, headers=None):
        h = {"Location": where}
        h.update(headers or {})
        self.send(303, b"", "text/plain", h)

    def cookie(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return ""

    def authed(self):
        if setup_needed():
            return False
        return not auth_required() or session_valid(self.cookie())

    def from_loopback(self):
        return self.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def read_body(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if n > 65536:
            return None
        return self.rfile.read(n)

    def page(self, html):
        self.send(200, html.replace("__VERSION__", VERSION), "text/html; charset=utf-8")

    # GET ------------------------------------------------------------------
    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/api/health":
            return self.json(200, {"ok": True, "version": VERSION})
        if path == "/api/summary":
            if self.from_loopback() or self.authed():
                return self.json(200, summary())
            return self.json(401, {"error": "sign in"})
        if path == "/icon.png":
            try:
                with open(ICON_FILE, "rb") as f:
                    return self.send(200, f.read(), "image/png", {"Cache-Control": "max-age=86400"})
            except OSError:
                return self.send(404, b"", "text/plain")
        if path == "/":
            if setup_needed():
                return self.page(SETUP_PAGE)
            if not self.authed():
                failed = "e=1" in urlsplit(self.path).query
                return self.page(LOGIN_PAGE.replace("__ERROR__", "Wrong password." if failed else ""))
            return self.page(PAGE)
        if path == "/api/status":
            if not self.authed():
                return self.json(401, {"error": "sign in"})
            return self.json(200, snapshot())
        if path == "/api/devices":
            if not self.authed():
                return self.json(401, {"error": "sign in"})
            return self.json(200, {"devices": device_list()})
        if path == "/api/mining/v1/status":
            if not device_for(self.headers.get("Authorization", "")):
                return self.json(401, {"error": "This app is no longer paired with the dashboard.", "code": "unpaired"})
            return self.json(200, crossbill_status())
        self.send(404, b"{}")

    # POST -----------------------------------------------------------------
    def do_POST(self):
        path = urlsplit(self.path).path
        if path == "/login":
            return self.login()
        if path == "/logout":
            return self.redirect("/", {"Set-Cookie": COOKIE + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"})
        if path.startswith("/api/mining/v1/"):
            return self.crossbill(path)

        # API: signed in, and a header a cross-site form cannot send.
        if not self.authed():
            return self.json(401, {"error": "sign in"})
        if self.headers.get("X-KDBox") != "1":
            return self.json(403, {"error": "bad request"})
        raw = self.read_body()
        try:
            body = json.loads(raw or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self.json(400, {"error": "bad request"})

        if path == "/api/miners":
            fields, err = clean_miner(body)
            if err:
                return self.json(400, {"error": err})
            m = dict(fields, id=secrets.token_hex(4))
            with lock:
                miners.append(m)
                save_miners()
            wake.set()
            return self.json(200, {"ok": True})

        if path == "/api/miners/edit":
            with lock:
                m = next((x for x in miners if x["id"] == body.get("id")), None)
            if not m:
                return self.json(400, {"error": "That miner is no longer on the list"})
            fields, err = clean_miner(body, existing=m)
            if err:
                return self.json(400, {"error": err})
            with lock:
                moved = (fields["host"], fields["port"], fields["user"]) != (m["host"], m.get("port", 22), m.get("user", "root"))
                m.update(fields)
                if body.get("forget_key"):
                    forget_key(m)
                if moved or body.get("forget_key") or "password" in fields:
                    ssh_extra.pop(m["id"], None)
                    latest[m["id"]] = {"state": "pending"}
                save_miners()
            wake.set()
            return self.json(200, {"ok": True})

        if path == "/api/remove":
            with lock:
                gone = [m for m in miners if m["id"] == body.get("id")]
                miners[:] = [m for m in miners if m["id"] != body.get("id")]
                latest.pop(body.get("id"), None)
                history.pop(body.get("id"), None)
                save_miners()
            for m in gone:
                forget_key(m)
            return self.json(200, {"ok": True})

        if path == "/api/action":
            return self.json(*run_action(body.get("id"), body.get("action")))

        if path == "/api/pair-code":
            return self.json(200, new_pair_code(body.get("origin")))

        if path == "/api/devices/remove":
            with lock:
                devices[:] = [d for d in devices if d["id"] != body.get("id")]
                save_devices()
            return self.json(200, {"ok": True})

        self.send(404, b"{}")

    def crossbill(self, path):
        """Crossbill's API: pair with a code from the page, then a key of its own."""
        raw = self.read_body()
        try:
            body = json.loads(raw or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self.json(400, {"error": "bad request"})
        if path == "/api/mining/v1/pair":
            if not take_pair_code(body.get("code", "")):
                with login_lock:  # one guess at a time, slowly
                    time.sleep(1)
                return self.json(403, {"error": "That pairing code is used up or out of date. Make a new one in the dashboard.",
                                       "code": "bad-code"})
            d, key = pair_device(body.get("label"))
            return self.json(200, {"key": key, "device_id": d["id"], "version": VERSION})
        device = device_for(self.headers.get("Authorization", ""))
        if not device:
            return self.json(401, {"error": "This app is no longer paired with the dashboard.", "code": "unpaired"})
        if path == "/api/mining/v1/action":
            return self.json(*run_action(body.get("id"), body.get("action")))
        if path == "/api/mining/v1/unpair":
            with lock:
                devices[:] = [d for d in devices if d["id"] != device["id"]]
                save_devices()
            return self.json(200, {"ok": True})
        self.send(404, b"{}")

    def login(self):
        if setup_needed() or not auth_required():
            return self.redirect("/")
        raw = self.read_body() or b""
        password = (parse_qs(raw.decode("utf-8", "replace")).get("password") or [""])[0]
        stored = auth_data().get("hash", "")
        if stored and check_password(password, stored):
            cookie = "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict" % (COOKIE, make_session(), SESSION_SECONDS)
            return self.redirect("/", {"Set-Cookie": cookie})
        with login_lock:  # one guess at a time, slowly
            time.sleep(1)
        return self.redirect("/?e=1")


# --------------------------------------------------------------------- pages
# Crossbill's palette: ember red, black and white, with a cyan eye. The black
# band carries the total, as Crossbill's carries the balance. Ember is kept for
# what must stand out (a safety stop, an unreachable miner, a hot chip) and for
# destructive buttons; the cyan eye marks miners that are working.

STYLE = r"""
:root{--ash:#eef0f1;--paper:#ffffff;--ink:#1d2327;--slate:#5b676e;--rule:#d5dadd;--ember:#c4402a;--ember-wash:#f8e4e0;
--eye:#13899b;--eye-wash:#e1f2f4;--field:#f5f6f7;--band:#000000;--on-band:#ffffff;--on-band-dim:#a9b3b9;--eye-glow:#3fd6e8;
--chart-line:var(--ink);--chart-fill:#1d23270f;--btn:#000000;--on-btn:#ffffff;color-scheme:light;
--sans:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;--mono:ui-monospace,SFMono-Regular,Menlo,monospace}
@media(prefers-color-scheme:dark){:root{--ash:#111517;--paper:#1b2124;--ink:#e8ecee;--slate:#97a3aa;--rule:#2c3539;
--ember:#e86a53;--ember-wash:#3b211c;--eye:#4fd5e8;--eye-wash:#13333a;--field:#20272b;--chart-fill:#e8ecee12;
--btn:#e8ecee;--on-btn:#111517;color-scheme:dark}}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;background:var(--ash);color:var(--ink);font:16px/1.45 var(--sans)}
.mute{color:var(--slate)}.small{font-size:13px}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:0;border-radius:12px;padding:9px 14px;
min-height:40px;font:inherit;font-size:14px;font-weight:700;cursor:pointer}
.btn.primary{background:var(--btn);color:var(--on-btn)}
.btn.secondary{background:var(--paper);color:var(--ink);border:1px solid var(--rule)}
.btn.danger{background:var(--paper);color:var(--ember);border:1px solid var(--rule)}
.btn.band{background:transparent;color:var(--on-band);border:1px solid #ffffff38}
input,select{font:inherit;padding:10px 12px;border-radius:10px;border:1px solid var(--rule);background:var(--field);color:var(--ink);min-width:0;width:100%}
input:focus,select:focus{outline:2px solid var(--eye);outline-offset:1px}
label{display:flex;flex-direction:column;gap:5px;font-size:13px;color:var(--slate)}
"""

LOGIN_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Crossbill Mining Dashboard</title><link rel="icon" href="/icon.png"><style>""" + STYLE + r"""
.wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
.card{background:var(--paper);border:1px solid var(--rule);border-radius:18px;padding:28px;width:100%;max-width:380px}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:20px}.brand img{width:44px;height:44px}
h1{font-size:21px;margin:0}form{display:flex;flex-direction:column;gap:14px}
.err{color:var(--ember);font-weight:700;min-height:20px;font-size:14px}
</style></head><body><div class="wrap"><div class="card">
<div class="brand"><img src="/icon.png" alt=""><div><h1>Crossbill Mining Dashboard</h1><div class="mute small">BLAKE2b / XBT</div></div></div>
<form method="post" action="/login">
<label>Password<input type="password" name="password" autocomplete="current-password" autofocus required></label>
<div class="err">__ERROR__</div>
<button class="btn primary" type="submit">Sign in</button>
</form>
<p class="mute small">Lost it? On StartOS, run the Set Password action. That also signs out every session.</p>
</div></div></body></html>
"""

SETUP_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Crossbill Mining Dashboard</title><link rel="icon" href="/icon.png"><style>""" + STYLE + r"""
.wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
.card{background:var(--paper);border:1px solid var(--rule);border-radius:18px;padding:28px;max-width:440px}
h1{font-size:21px;margin:0 0 12px}code{font-family:var(--mono);font-size:14px}
</style></head><body><div class="wrap"><div class="card">
<h1>Set a password first</h1>
<p>This dashboard can be reached from other devices, so it shows nothing until it has a password.</p>
<p>On StartOS, run the <b>Set Password</b> action, then reload this page.</p>
<p class="mute small">Running it yourself: <code>python3 kdbox_dashboard.py set-password</code></p>
</div></div></body></html>
"""

PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Crossbill Mining Dashboard</title><link rel="icon" href="/icon.png"><style>""" + STYLE + r"""
.band{background:var(--band);color:var(--on-band);padding:18px 24px 26px}
.band .in{max-width:1180px;margin:0 auto}
.top{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.top img{width:34px;height:34px}.top h1{font-size:18px;margin:0;font-weight:700}
.top .sp{flex:1}.dim{color:var(--on-band-dim)}
.top .btn{min-height:34px;padding:6px 12px}.top form{display:block}
.tag{font-size:11px;font-weight:700;letter-spacing:.6px;text-transform:uppercase;padding:3px 9px;border-radius:99px;border:1px solid #ffffff38;color:var(--on-band-dim)}
.total{margin-top:22px;display:flex;align-items:flex-end;gap:28px;flex-wrap:wrap}
.big{font-size:40px;font-weight:700;line-height:1;font-variant-numeric:tabular-nums}
.big small{font-size:17px;font-weight:600;color:var(--on-band-dim);margin-left:6px}
.label{font-size:12px;letter-spacing:.6px;text-transform:uppercase}
.band .label{color:var(--on-band-dim)}
.stat{font-size:21px;font-weight:700;font-variant-numeric:tabular-nums}
.stat small{font-size:13px;font-weight:600;color:var(--on-band-dim);margin-left:4px}
.eye{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:7px;vertical-align:1px}
main{max-width:1180px;margin:0 auto;padding:22px 24px 60px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:16px}
.card{background:var(--paper);border:1px solid var(--rule);border-radius:16px;padding:18px;display:flex;flex-direction:column;gap:12px}
.head{display:flex;align-items:center;gap:10px}.head h2{font-size:17px;margin:0}
.pill{font-size:11px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;padding:3px 9px;border-radius:99px;white-space:nowrap}
.pill.mining{color:var(--eye);background:var(--eye-wash)}
.pill.fault,.pill.offline{color:var(--ember);background:var(--ember-wash)}
.pill.stopped,.pill.idle,.pill.pending{color:var(--slate);background:var(--field)}
.card .label{color:var(--slate)}
.rate{font-size:27px;font-weight:700;font-variant-numeric:tabular-nums}
.rate small{font-size:14px;font-weight:600;color:var(--slate);margin-left:4px}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px 12px}
.stats .v{font-size:16px;font-weight:700;font-variant-numeric:tabular-nums}
.hot{color:var(--ember)}
svg.spark{width:100%;height:44px;display:block}
.note{padding:10px 12px;border-radius:10px;font-size:14px;background:var(--ember-wash);color:var(--ember);font-weight:600}
.note.soft{background:var(--field);color:var(--slate);font-weight:500}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.kv{word-break:break-all;font-size:13px}
details{font-size:13px}summary{cursor:pointer;color:var(--slate)}
pre{background:var(--field);border:1px solid var(--rule);border-radius:10px;padding:10px;overflow:auto;font:12px/1.4 var(--mono);
max-height:220px;white-space:pre-wrap;word-break:break-word;margin:8px 0 0}
.empty{padding:28px;text-align:center}
#formbox{margin-top:22px}
form{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;align-items:end}
.check{flex-direction:row;align-items:center;gap:8px;color:var(--ink);font-size:14px}.check input{width:auto}
#msg{color:var(--ember);font-size:14px;font-weight:600;min-height:18px}
#apps{margin-top:16px}.app{display:flex;align-items:center;gap:10px;padding:10px 0;border-top:1px solid var(--rule)}
.app:first-child{border-top:0}.app .sp{flex:1}
.scrim{position:fixed;inset:0;background:#000000a6;display:flex;align-items:center;justify-content:center;padding:20px;z-index:9}
.sheet{background:var(--paper);border-radius:18px;padding:22px;width:100%;max-width:420px;display:flex;flex-direction:column;gap:12px}
.sheet h2{font-size:19px;margin:0}.qr{background:#fff;border-radius:12px;padding:8px;width:100%;max-width:300px;align-self:center}
.qr svg{display:block;width:100%;height:auto}
textarea{font:12px/1.4 var(--mono);padding:8px;border-radius:10px;border:1px solid var(--rule);background:var(--field);
color:var(--ink);width:100%;height:72px;resize:none;word-break:break-all}
</style></head><body>
<div class="band"><div class="in">
  <div class="top"><img src="/icon.png" alt=""><h1>Crossbill Mining Dashboard</h1><span class="dim small">BLAKE2b / XBT</span>
    <span class="sp"></span><span id="demo" class="tag" hidden>Demo data</span><span id="tick" class="dim small"></span>
    <button class="btn band" type="button" id="pairbtn">Pair Crossbill</button>
    <form id="out" method="post" action="/logout" hidden><button class="btn band" type="submit">Sign out</button></form></div>
  <div class="total" id="totals"></div>
</div></div>
<main>
<div class="grid" id="grid"></div>
<div class="card" id="formbox">
  <div class="head"><h2 id="ftitle">Add a miner</h2></div>
  <form id="mform" autocomplete="off">
    <label>Kind of miner<select name="kind" id="fkind">
      <option value="kdbox">KD Box converted to BLAKE2b (over SSH)</option>
      <option value="goldshell">Goldshell stock firmware: HS Box and similar (no SSH)</option></select></label>
    <label>Name<input name="name" placeholder="KD Box 1"></label>
    <label>IP address<input name="host" placeholder="192.168.1.87" required></label>
    <label class="ssh">SSH user<input name="user" value="root"></label>
    <label><span id="fpwlabel">SSH password</span><input name="password" type="password" autocomplete="new-password"></label>
    <label class="ssh">SSH port<input name="port" value="22" inputmode="numeric"></label>
    <div class="row"><button class="btn primary" type="submit" id="fsave">Add miner</button>
      <button class="btn secondary" type="button" id="fcancel" hidden>Cancel</button></div>
  </form>
  <label class="check" id="fkey" hidden><input type="checkbox" id="forget"> Forget saved SSH key (after resetting or replacing this box)</label>
  <div id="msg"></div>
  <div class="mute small" id="fhelp"></div>
  <div class="mute small">Passwords stay on this server. Version __VERSION__.</div>
</div>
<div class="card" id="apps">
  <div class="head"><h2>Crossbill Wallet</h2></div>
  <div class="mute small">Crossbill's Mining tab shows these miners and can stop and resume them. Pair it with the
    Pair Crossbill button at the top. Removing an app here cuts it off at once.</div>
  <div id="applist"></div>
</div>
</main>
<div class="scrim" id="pairbox" hidden><div class="sheet" role="dialog" aria-labelledby="pairtitle">
  <h2 id="pairtitle">Pair Crossbill</h2>
  <div class="mute small">In Crossbill, open the Mining tab and tap Pair, then scan this code. It works once, for 10 minutes.</div>
  <div class="qr" id="pairqr"></div>
  <div id="pairwarn" class="note soft" hidden></div>
  <label>Or copy the code into Crossbill<textarea id="pairtext" readonly></textarea></label>
  <div class="row"><button class="btn secondary" type="button" id="paircopy">Copy</button>
    <span class="mute small" id="pairexp" style="margin-left:auto"></span>
    <button class="btn primary" type="button" id="pairdone">Done</button></div>
</div></div>
<script>
var editing=null,openLogs=new Set(),last=null;
function h(tag,attrs){var e=document.createElement(tag),kids=[].slice.call(arguments,2);
  for(var k in(attrs||{})){var v=attrs[k];if(k==="on"){for(var ev in v)e.addEventListener(ev,v[ev]);}
    else if(k==="class")e.className=v;else if(v!==false&&v!=null)e.setAttribute(k,v);}
  kids.flat(9).forEach(function(c){if(c==null||c===false)return;e.append(c.nodeType?c:document.createTextNode(String(c)));});return e;}
function fmt(n,d){d=d||0;return n==null?"-":Number(n).toLocaleString(undefined,{maximumFractionDigits:d,minimumFractionDigits:d});}
function rate(g){if(g==null)return["-",""];return g>=1000?[fmt(g/1000,2),"TH/s"]:[fmt(g,0),"GH/s"];}
function dur(s){if(s==null)return"-";s=Math.floor(s);var d=Math.floor(s/86400),hh=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);
  return d?d+"d "+hh+"h":hh?hh+"h "+m+"m":m+"m";}
function ago(t){if(!t)return"";var s=Math.max(0,Math.round(Date.now()/1000-t));return s<5?"just now":s+"s ago";}
function post(path,body){return fetch(path,{method:"POST",headers:{"Content-Type":"application/json","X-KDBox":"1"},
  body:JSON.stringify(body)}).then(function(r){if(r.status===401){location.reload();return{};}return r.json();});}
function spark(hist){var NS="http://www.w3.org/2000/svg",svg=document.createElementNS(NS,"svg");svg.setAttribute("class","spark");
  svg.setAttribute("viewBox","0 0 300 44");svg.setAttribute("preserveAspectRatio","none");if(hist.length<2)return svg;
  var max=Math.max.apply(null,hist.map(function(p){return p[1];}).concat([1]));
  var pts=hist.map(function(p,i){return(i/(hist.length-1)*300).toFixed(1)+","+(41-p[1]/max*38).toFixed(1);}).join(" ");
  var area=document.createElementNS(NS,"polygon");area.setAttribute("points","0,44 "+pts+" 300,44");area.setAttribute("fill","var(--chart-fill)");
  var line=document.createElementNS(NS,"polyline");line.setAttribute("points",pts);line.setAttribute("fill","none");
  line.setAttribute("stroke","var(--chart-line)");line.setAttribute("stroke-width","1.6");line.setAttribute("vector-effect","non-scaling-stroke");
  svg.append(area,line);return svg;}
function stat(label,value,cls){return h("div",null,h("div",{class:"label"},label),h("div",{class:"v "+(cls||"")},value));}
var LABEL={mining:"Mining",fault:"Safety stop",stopped:"Stopped",offline:"Offline",idle:"Not mining",pending:"Checking"};
function act(m,action,question){if(question&&!confirm(question))return;
  post("/api/action",{id:m.id,action:action}).then(function(r){if(r.ok===false)alert(r.error||"The miner did not accept the command.");refresh();});}
function card(m){var s=m.status,c=h("div",{class:"card"}),gs=m.kind==="goldshell";
  c.append(h("div",{class:"head"},h("h2",null,m.name),h("span",{class:"pill "+s.state},LABEL[s.state]||s.state),
    h("span",{class:"mute small",style:"margin-left:auto"},m.host)));
  if(s.state==="offline")c.append(h("div",{class:"note"},s.error||"No response"));
  else if(s.state!=="pending"){
    if(s.fault)c.append(h("div",{class:"note"},"Safety stop: "+s.fault+". Check the fans and airflow before restarting."));
    if(s.state==="idle")c.append(h("div",{class:"note soft"},gs?"The miner is on but not hashing. It may still be starting, or it has lost its pool.":"The BLAKE2b miner is not answering. It may still be starting: a boot takes about two minutes."));
    var r=rate(s.hash_now),a=rate(s.hash_avg);
    c.append(h("div",null,h("div",{class:"label"},"Hashrate"),h("div",{class:"rate"},r[0],h("small",null,r[1]),
      s.hash_avg!=null?h("small",null," avg "+a[0]+" "+a[1]):null)),spark(m.history));
    var tmax=s.temps.length?Math.max.apply(null,s.temps):null,tot=(s.accepted||0)+(s.rejected||0);
    var slow=!gs&&s.state==="mining"&&s.fans.some(function(f){return f<1000;});
    c.append(h("div",{class:"stats"},stat("Accepted",fmt(s.accepted)),
      stat("Rejected",fmt(s.rejected)+(tot?" ("+fmt(s.rejected/tot*100,1)+"%)":"")),stat("HW errors",fmt(s.hw_errors)),
      stat("Temp",s.temps.length?s.temps.map(function(t){return fmt(t,0);}).join(" / ")+" C":"-",tmax>=(s.hot_at||78)?"hot":""),
      stat("Fans",s.fans.length?s.fans.map(function(f){return fmt(f,0);}).join(" / "):"-",slow?"hot":""),
      stat("Uptime",dur(s.elapsed))));
    if(s.pool)c.append(h("div",{class:"kv"},h("span",{class:"mute"},"Pool "),s.pool,h("br"),h("span",{class:"mute"},"Worker "),s.worker,
      gs&&s.model?[h("br"),h("span",{class:"mute"},"Miner "),s.model.replace("Goldshell-","Goldshell ")+(s.firmware?", firmware "+s.firmware:"")+(s.algo?", "+s.algo:"")]:null));
    c.append(h("details",{open:openLogs.has(m.id)||null,on:{toggle:function(e){e.target.open?openLogs.add(m.id):openLogs.delete(m.id);}}},
      h("summary",null,gs?"Raw miner output":"Log and raw miner output"),gs?null:h("pre",null,s.log||"(the log is empty)"),h("pre",null,s.raw||"(no output)")));}
  var row=h("div",{class:"row"});
  var can=!gs||s.controls;
  if(can&&(s.state==="mining"||s.state==="idle"))row.append(h("button",{class:"btn secondary",on:{click:function(){act(m,"stop","Stop mining on "+m.name+"?");}}},"Stop"));
  if(can&&s.state==="stopped")row.append(h("button",{class:"btn primary",on:{click:function(){act(m,"resume");}}},"Resume"));
  if(gs&&!s.controls&&s.state==="stopped")c.append(h("div",{class:"note soft"},"Stopped on the miner's own page. Add its dashboard password here (Edit) to resume it from this page."));
  if(s.state==="fault")row.append(h("button",{class:"btn secondary",on:{click:function(){act(m,"clear","Clear the safety stop and restart "+m.name+"? Do this only after checking its fans and airflow.");}}},"Clear fault and restart"));
  row.append(h("button",{class:"btn secondary",on:{click:function(){startEdit(m);}}},"Edit"),
    h("span",{class:"mute small",style:"margin-left:auto"},ago(s.checked)),
    h("button",{class:"btn danger",on:{click:function(){if(confirm("Remove "+m.name+" from this dashboard? The miner itself is not changed."))
      post("/api/remove",{id:m.id}).then(function(){if(editing===m.id)stopEdit();refresh();});}}},"Remove"));
  c.append(row);return c;}
function render(d){last=d;document.getElementById("demo").hidden=!d.demo;document.getElementById("out").hidden=!d.auth;
  var ms=d.miners,on=ms.filter(function(m){return m.status.state==="mining";});
  var total=on.reduce(function(a,m){return a+(m.status.hash_now||0);},0);
  var acc=ms.reduce(function(a,m){return a+(m.status.accepted||0);},0),rej=ms.reduce(function(a,m){return a+(m.status.rejected||0);},0);
  var temps=[].concat.apply([],ms.map(function(m){return m.status.temps||[];})),hottest=temps.length?Math.max.apply(null,temps):null;
  var trouble=ms.filter(function(m){return["fault","offline","idle"].indexOf(m.status.state)>=0;}).length;
  var tr=rate(ms.length?total:null);
  document.getElementById("totals").replaceChildren(
    h("div",null,h("div",{class:"label"},"Total hashrate"),h("div",{class:"big"},tr[0],h("small",null,tr[1]))),
    h("div",null,h("div",{class:"label"},"Miners"),h("div",{class:"stat"},
      h("span",{class:"eye",style:"background:"+(trouble?"var(--ember)":"var(--eye-glow)")}),on.length,h("small",null,"of "+ms.length+" mining"))),
    h("div",null,h("div",{class:"label"},"Accepted"),h("div",{class:"stat"},fmt(acc),h("small",null,acc+rej?fmt(rej/(acc+rej)*100,1)+"% rejected":""))),
    h("div",null,h("div",{class:"label"},"Hottest chip"),h("div",{class:"stat"},hottest==null?"-":fmt(hottest,0),h("small",null,"C"))));
  document.getElementById("grid").replaceChildren.apply(document.getElementById("grid"),ms.length?ms.map(card):
    [h("div",{class:"card empty mute"},"No miners yet. Add one below: a converted KD Box with its SSH password, or a Goldshell on stock firmware by its IP address alone.")]);
  document.getElementById("tick").textContent="Refreshes every "+d.poll+" s";}
function refresh(){fetch("/api/status").then(function(r){if(r.status===401){location.reload();return null;}return r.json();})
  .then(function(d){if(d)render(d);}).catch(function(){document.getElementById("tick").textContent="The dashboard is not answering";});}
var F=document.getElementById("mform");
function kindUI(){var gs=F.kind.value==="goldshell";
  [].forEach.call(F.querySelectorAll(".ssh"),function(e){e.hidden=gs;});
  document.getElementById("fpwlabel").textContent=gs?"Miner's dashboard password (optional)":"SSH password";
  F.name.placeholder=gs?"HS Box 1":"KD Box 1";
  document.getElementById("fkey").hidden=gs||!editing;
  document.getElementById("fhelp").textContent=gs?"Read through the miner's own web page, with nothing installed on it. The password is the one for the miner's page, needed only for Stop and Resume. Tested with the HS Box on firmware 2.2.6.":
    "For an original KD Box running the kd-video800.sh conversion.";}
function startEdit(m){editing=m.id;F.kind.value=m.kind||"kdbox";F.kind.disabled=true;F.name.value=m.name;F.host.value=m.host;
  if(m.kind!=="goldshell"){F.user.value=m.user;F.port.value=m.port;}F.password.value="";
  F.password.placeholder=m.has_password?"Leave blank to keep":"";document.getElementById("ftitle").textContent="Edit "+m.name;
  document.getElementById("fsave").textContent="Save";document.getElementById("fcancel").hidden=false;
  document.getElementById("forget").checked=false;document.getElementById("msg").textContent="";kindUI();
  document.getElementById("formbox").scrollIntoView({behavior:"smooth"});F.host.focus();}
function stopEdit(){editing=null;F.kind.disabled=false;F.reset();F.user.value="root";F.port.value="22";F.password.placeholder="";
  document.getElementById("ftitle").textContent="Add a miner";document.getElementById("fsave").textContent="Add miner";
  document.getElementById("fcancel").hidden=true;kindUI();}
F.kind.addEventListener("change",kindUI);kindUI();
document.getElementById("fcancel").addEventListener("click",function(){stopEdit();document.getElementById("msg").textContent="";});
F.addEventListener("submit",function(e){e.preventDefault();var body=Object.fromEntries(new FormData(F));body.kind=F.kind.value;
  var path="/api/miners";if(editing){path="/api/miners/edit";body.id=editing;body.forget_key=document.getElementById("forget").checked;}
  post(path,body).then(function(r){document.getElementById("msg").textContent=r.error||"";
    if(r.ok){stopEdit();setTimeout(refresh,1500);setTimeout(refresh,6000);refresh();}});});
function apps(){fetch("/api/devices").then(function(r){return r.ok?r.json():null;}).then(function(d){if(!d)return;
  var list=document.getElementById("applist");
  list.replaceChildren.apply(list,d.devices.length?d.devices.map(function(a){
    return h("div",{class:"app"},h("div",null,h("div",null,a.label),h("div",{class:"mute small"},
      "Paired "+new Date(a.paired*1000).toLocaleDateString()+", last seen "+new Date(a.seen*1000).toLocaleString())),
      h("span",{class:"sp"}),h("button",{class:"btn danger",on:{click:function(){if(confirm("Remove "+a.label+"? It stops seeing these miners at once."))
        post("/api/devices/remove",{id:a.id}).then(apps);}}},"Remove"));}):[h("div",{class:"mute small",style:"padding-top:10px"},"No app is paired yet.")]);});}
var pairTimer=null;
function closePair(){document.getElementById("pairbox").hidden=true;clearInterval(pairTimer);apps();}
document.getElementById("pairbtn").addEventListener("click",function(){
  post("/api/pair-code",{origin:location.origin}).then(function(r){if(!r.text)return;
    document.getElementById("pairqr").innerHTML=r.svg;document.getElementById("pairtext").value=r.text;
    var w=document.getElementById("pairwarn");w.hidden=r.urls.length>0;
    w.textContent="This dashboard doesn't know its .onion address, so Crossbill on an iPhone can't reach it away from here. "+
      "On StartOS this fills in by itself. Otherwise open this page at its .onion address and make the code there.";
    document.getElementById("pairbox").hidden=false;clearInterval(pairTimer);
    var tick=function(){var s=Math.max(0,Math.round((r.expires-Date.now())/1000));
      document.getElementById("pairexp").textContent=s?"Expires in "+Math.floor(s/60)+":"+String(s%60).padStart(2,"0"):"Expired, make a new one";};
    tick();pairTimer=setInterval(tick,1000);});});
document.getElementById("pairdone").addEventListener("click",closePair);
document.getElementById("pairbox").addEventListener("click",function(e){if(e.target.id==="pairbox")closePair();});
document.getElementById("paircopy").addEventListener("click",function(){var t=document.getElementById("pairtext");t.select();
  (navigator.clipboard?navigator.clipboard.writeText(t.value):Promise.reject()).catch(function(){document.execCommand("copy");});});
refresh();setInterval(refresh,5000);apps();setInterval(apps,30000);
</script></body></html>
"""


# --------------------------------------------------------------------- main

def cli_set_password():
    rest = [a for a in ARGS if a != "set-password"]
    password = rest[0] if rest else sys.stdin.readline().rstrip("\n")
    if len(password) < 8:
        print("The password must be at least 8 characters.", file=sys.stderr)
        sys.exit(1)
    set_password(password)
    print("Password set. Every open session is signed out.")


def cli_convert():
    """`convert --json` reads one JSON object from stdin and prints one; otherwise it asks."""
    ensure_data_dir()
    setup_runtime()
    if "--json" in ARGS:
        try:
            body = json.loads(sys.stdin.read() or "{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            print(json.dumps({"ok": False, "message": "bad request", "steps": []}))
            return
        print(json.dumps(convert_kdbox(body)))
        return
    import getpass
    print("Convert an original Goldshell KD Box to BLAKE2b with kd-video800.sh by Mining Degen.")
    print("Not for the KD Box Pro or KD Box II. The script replaces the miner's stock fan and heat control")
    print("with its own safety stop at 84 C.\n")
    body = {
        "host": input("Miner IP address: "),
        "name": input("Name on the dashboard [KD Box]: "),
        "password": getpass.getpass("Root SSH password [blank tries %s]: " % ", then ".join(FACTORY_PASSWORDS)),
        "web_password": getpass.getpass("Miner page password, used only if SSH is off [%s]: " % FACTORY_WEB_PASSWORD),
        "pool_host": input("Pool host: "),
        "pool_port": input("Pool port: "),
        "worker": input("Worker (payout address, a dot, a label; no spaces): "),
        "pool_pass": input("Pool password [x]: "),
    }
    print("\nWorking. This takes up to a minute, or three if SSH has to be started first.")
    res = convert_kdbox(body)
    for step in res["steps"]:
        print("  - " + step)
    print(res["message"])
    sys.exit(0 if res["ok"] else 1)


def main():
    if "--version" in ARGS:
        print(VERSION)
        return
    if ARGS[:1] == ["set-password"]:
        cli_set_password()
        return
    if ARGS[:1] == ["convert"]:
        cli_convert()
        return
    ensure_data_dir()
    setup_runtime()
    load_miners()
    load_devices()
    if DEMO and not miners:
        miners.extend([
            {"id": "demo1", "name": "KD Box 1", "host": "192.168.1.87", "port": 22, "user": "root"},
            {"id": "demo2", "name": "KD Box 2", "host": "192.168.1.88", "port": 22, "user": "root"},
            {"id": "demo3", "kind": "goldshell", "name": "HS Box 1", "host": "192.168.1.90", "port": 80, "user": "admin", "password": "demo"},
        ])
    threading.Thread(target=poller, daemon=True).start()
    try:
        srv = ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError as e:
        print("Could not listen on %s:%d (%s). Is the dashboard already running?" % (HOST, PORT, e))
        sys.exit(1)
    url = "http://%s:%d" % ("127.0.0.1" if LOOPBACK else HOST, PORT)
    print("kdbox-dashboard %s on %s, data in %s, %s" % (
        VERSION, url, DATA, "password set" if password_set() else "no password"), flush=True)
    if LOOPBACK and not NO_BROWSER:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
