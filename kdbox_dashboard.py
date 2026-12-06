#!/usr/bin/env python3
"""
KD Box Dashboard

A web dashboard for original Goldshell KD Box miners converted to mine BLAKE2b
(XBT) with the kd-video800.sh script. It signs in to each miner over SSH, runs
the same status queries the script uses, and shows the results in a browser.

Runs on its own (macOS or Linux) or as a StartOS service.

  python3 kdbox_dashboard.py                    start the dashboard
  python3 kdbox_dashboard.py --demo             fake data, no miner is contacted
  python3 kdbox_dashboard.py --no-browser       do not open a browser tab
  python3 kdbox_dashboard.py set-password [PW]  set the sign-in password
                                                (read from stdin when left out)
  python3 kdbox_dashboard.py --version

Settings, from environment variables:

  KDBOX_HOST      address to listen on     default 127.0.0.1
  KDBOX_PORT      port to listen on        default 8765
  KDBOX_DATA_DIR  miners, keys, password   default ~/.kdbox-dashboard
  KDBOX_SSH       ssh client to run        default ssh

Listening on 127.0.0.1 with no password set, the dashboard is open to this
computer only. On any other address it refuses to show anything until a
password is set.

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
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

VERSION = "0.1.0"

ARGS = sys.argv[1:]
DEMO = "--demo" in ARGS
NO_BROWSER = "--no-browser" in ARGS

HOST = os.environ.get("KDBOX_HOST", "127.0.0.1")
PORT = int(os.environ.get("KDBOX_PORT", "8765"))
DATA = os.path.abspath(os.path.expanduser(os.environ.get("KDBOX_DATA_DIR", "~/.kdbox-dashboard")))
SSH = os.environ.get("KDBOX_SSH", "ssh")
LOOPBACK = HOST in ("127.0.0.1", "localhost", "::1")

POLL_SECONDS = 10
HISTORY_POINTS = 360  # one hour at 10 s
SESSION_SECONDS = 30 * 24 * 3600
COOKIE = "kdbox_session"
PBKDF2_ITERATIONS = 600_000

MINERS_FILE = os.path.join(DATA, "miners.json")
AUTH_FILE = os.path.join(DATA, "auth.json")
KEYS_DIR = os.path.join(DATA, "host-keys")
ICON_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icon.png")

D = "/mnt/config"
RPC = "/usr/bin/intminer-rpc"
STATUS_CMD = (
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

lock = threading.Lock()
miners = []          # dicts: id, name, host, port, user, password
latest = {}          # id -> status dict
history = {}         # id -> deque of [timestamp, GH/s]
ssh_extra = {}       # id -> {ssh option: set(algorithms)}
wake = threading.Event()
login_lock = threading.Lock()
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


def load_miners():
    global miners
    try:
        with open(MINERS_FILE) as f:
            data = json.load(f)
        miners = [m for m in data if isinstance(m, dict) and m.get("id") and m.get("host")]
    except (OSError, ValueError):
        miners = []


def save_miners():
    write_json(MINERS_FILE, miners)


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


def run_ssh(m, remote_cmd, timeout=25):
    """Run a command on the miner. Returns (ok, stdout, error message)."""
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
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                               stdin=subprocess.DEVNULL, env=env, start_new_session=True)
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


# --------------------------------------------------------------------- demo

def demo_status(m):
    t = time.time()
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
                "id": m["id"], "name": m["name"], "host": m["host"],
                "port": m.get("port", 22), "user": m.get("user", "root"),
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
    """Returns (fields, error). On edit, a blank password keeps the old one."""
    host = str(body.get("host", "")).strip()
    if not HOST_RE.match(host):
        return None, "Enter the miner's IP address, for example 192.168.1.87"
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
    fields = {"name": name, "host": host, "port": port, "user": user}
    if password or existing is None:
        fields["password"] = password
    return fields, None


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
        self.send(404, b"{}")

    # POST -----------------------------------------------------------------
    def do_POST(self):
        path = urlsplit(self.path).path
        if path == "/login":
            return self.login()
        if path == "/logout":
            return self.redirect("/", {"Set-Cookie": COOKIE + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"})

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
            with lock:
                m = next((dict(x) for x in miners if x["id"] == body.get("id")), None)
            cmd = ACTIONS.get(body.get("action"))
            if not m or not cmd:
                return self.json(400, {"error": "unknown miner or action"})
            if DEMO:
                return self.json(200, {"ok": True, "output": "demo mode: nothing was sent"})
            ok, out, err = run_ssh(m, cmd + "; echo @@END", timeout=30)
            wake.set()
            return self.json(200, {"ok": ok, "output": out.replace("@@END", "").strip(), "error": err})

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
body{margin:0;background:var(--ash);color:var(--ink);font:16px/1.45 var(--sans)}
.mute{color:var(--slate)}.small{font-size:13px}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:0;border-radius:12px;padding:9px 14px;
min-height:40px;font:inherit;font-size:14px;font-weight:700;cursor:pointer}
.btn.primary{background:var(--btn);color:var(--on-btn)}
.btn.secondary{background:var(--paper);color:var(--ink);border:1px solid var(--rule)}
.btn.danger{background:var(--paper);color:var(--ember);border:1px solid var(--rule)}
.btn.band{background:transparent;color:var(--on-band);border:1px solid #ffffff38}
input{font:inherit;padding:10px 12px;border-radius:10px;border:1px solid var(--rule);background:var(--field);color:var(--ink);min-width:0;width:100%}
input:focus{outline:2px solid var(--eye);outline-offset:1px}
label{display:flex;flex-direction:column;gap:5px;font-size:13px;color:var(--slate)}
"""

LOGIN_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KD Box Dashboard</title><link rel="icon" href="/icon.png"><style>""" + STYLE + r"""
.wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
.card{background:var(--paper);border:1px solid var(--rule);border-radius:18px;padding:28px;width:100%;max-width:380px}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:20px}.brand img{width:44px;height:44px}
h1{font-size:21px;margin:0}form{display:flex;flex-direction:column;gap:14px}
.err{color:var(--ember);font-weight:700;min-height:20px;font-size:14px}
</style></head><body><div class="wrap"><div class="card">
<div class="brand"><img src="/icon.png" alt=""><div><h1>KD Box Dashboard</h1><div class="mute small">BLAKE2b / XBT</div></div></div>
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
<title>KD Box Dashboard</title><link rel="icon" href="/icon.png"><style>""" + STYLE + r"""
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
<title>KD Box Dashboard</title><link rel="icon" href="/icon.png"><style>""" + STYLE + r"""
.band{background:var(--band);color:var(--on-band);padding:18px 24px 26px}
.band .in{max-width:1180px;margin:0 auto}
.top{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.top img{width:34px;height:34px}.top h1{font-size:18px;margin:0;font-weight:700}
.top .sp{flex:1}.dim{color:var(--on-band-dim)}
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
</style></head><body>
<div class="band"><div class="in">
  <div class="top"><img src="/icon.png" alt=""><h1>KD Box Dashboard</h1><span class="dim small">BLAKE2b / XBT</span>
    <span class="sp"></span><span id="demo" class="tag" hidden>Demo data</span><span id="tick" class="dim small"></span>
    <form id="out" method="post" action="/logout" hidden><button class="btn band" type="submit">Sign out</button></form></div>
  <div class="total" id="totals"></div>
</div></div>
<main>
<div class="grid" id="grid"></div>
<div class="card" id="formbox">
  <div class="head"><h2 id="ftitle">Add a miner</h2></div>
  <form id="mform" autocomplete="off">
    <label>Name<input name="name" placeholder="KD Box 1"></label>
    <label>IP address<input name="host" placeholder="192.168.1.87" required></label>
    <label>SSH user<input name="user" value="root"></label>
    <label>SSH password<input name="password" type="password" autocomplete="new-password"></label>
    <label>SSH port<input name="port" value="22" inputmode="numeric"></label>
    <div class="row"><button class="btn primary" type="submit" id="fsave">Add miner</button>
      <button class="btn secondary" type="button" id="fcancel" hidden>Cancel</button></div>
  </form>
  <label class="check" id="fkey" hidden><input type="checkbox" id="forget"> Forget saved SSH key (after resetting or replacing this box)</label>
  <div id="msg"></div>
  <div class="mute small">SSH passwords stay on this server. Version __VERSION__.</div>
</div>
</main>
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
function card(m){var s=m.status,c=h("div",{class:"card"});
  c.append(h("div",{class:"head"},h("h2",null,m.name),h("span",{class:"pill "+s.state},LABEL[s.state]||s.state),
    h("span",{class:"mute small",style:"margin-left:auto"},m.host)));
  if(s.state==="offline")c.append(h("div",{class:"note"},s.error||"No response"));
  else if(s.state!=="pending"){
    if(s.fault)c.append(h("div",{class:"note"},"Safety stop: "+s.fault+". Check the fans and airflow before restarting."));
    if(s.state==="idle")c.append(h("div",{class:"note soft"},"The BLAKE2b miner is not answering. It may still be starting: a boot takes about two minutes."));
    var r=rate(s.hash_now),a=rate(s.hash_avg);
    c.append(h("div",null,h("div",{class:"label"},"Hashrate"),h("div",{class:"rate"},r[0],h("small",null,r[1]),
      s.hash_avg!=null?h("small",null," avg "+a[0]+" "+a[1]):null)),spark(m.history));
    var tmax=s.temps.length?Math.max.apply(null,s.temps):null,tot=(s.accepted||0)+(s.rejected||0);
    var slow=s.state==="mining"&&s.fans.some(function(f){return f<1000;});
    c.append(h("div",{class:"stats"},stat("Accepted",fmt(s.accepted)),
      stat("Rejected",fmt(s.rejected)+(tot?" ("+fmt(s.rejected/tot*100,1)+"%)":"")),stat("HW errors",fmt(s.hw_errors)),
      stat("Temp",s.temps.length?s.temps.map(function(t){return fmt(t,0);}).join(" / ")+" C":"-",tmax>=78?"hot":""),
      stat("Fans",s.fans.length?s.fans.map(function(f){return fmt(f,0);}).join(" / "):"-",slow?"hot":""),
      stat("Uptime",dur(s.elapsed))));
    if(s.pool)c.append(h("div",{class:"kv"},h("span",{class:"mute"},"Pool "),s.pool,h("br"),h("span",{class:"mute"},"Worker "),s.worker));
    c.append(h("details",{open:openLogs.has(m.id)||null,on:{toggle:function(e){e.target.open?openLogs.add(m.id):openLogs.delete(m.id);}}},
      h("summary",null,"Log and raw miner output"),h("pre",null,s.log||"(the log is empty)"),h("pre",null,s.raw||"(no output)")));}
  var row=h("div",{class:"row"});
  if(s.state==="mining"||s.state==="idle")row.append(h("button",{class:"btn secondary",on:{click:function(){act(m,"stop","Stop mining on "+m.name+"?");}}},"Stop"));
  if(s.state==="stopped")row.append(h("button",{class:"btn primary",on:{click:function(){act(m,"resume");}}},"Resume"));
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
    [h("div",{class:"card empty mute"},"No miners yet. Add your KD Box below with its IP address and SSH password.")]);
  document.getElementById("tick").textContent="Refreshes every "+d.poll+" s";}
function refresh(){fetch("/api/status").then(function(r){if(r.status===401){location.reload();return null;}return r.json();})
  .then(function(d){if(d)render(d);}).catch(function(){document.getElementById("tick").textContent="The dashboard is not answering";});}
var F=document.getElementById("mform");
function startEdit(m){editing=m.id;F.name.value=m.name;F.host.value=m.host;F.user.value=m.user;F.port.value=m.port;F.password.value="";
  F.password.placeholder="Leave blank to keep";document.getElementById("ftitle").textContent="Edit "+m.name;
  document.getElementById("fsave").textContent="Save";document.getElementById("fcancel").hidden=false;
  document.getElementById("fkey").hidden=false;document.getElementById("forget").checked=false;document.getElementById("msg").textContent="";
  document.getElementById("formbox").scrollIntoView({behavior:"smooth"});F.host.focus();}
function stopEdit(){editing=null;F.reset();F.user.value="root";F.port.value="22";F.password.placeholder="";
  document.getElementById("ftitle").textContent="Add a miner";document.getElementById("fsave").textContent="Add miner";
  document.getElementById("fcancel").hidden=true;document.getElementById("fkey").hidden=true;}
document.getElementById("fcancel").addEventListener("click",function(){stopEdit();document.getElementById("msg").textContent="";});
F.addEventListener("submit",function(e){e.preventDefault();var body=Object.fromEntries(new FormData(F));
  var path="/api/miners";if(editing){path="/api/miners/edit";body.id=editing;body.forget_key=document.getElementById("forget").checked;}
  post(path,body).then(function(r){document.getElementById("msg").textContent=r.error||"";
    if(r.ok){stopEdit();setTimeout(refresh,1500);setTimeout(refresh,6000);refresh();}});});
refresh();setInterval(refresh,5000);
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


def main():
    if "--version" in ARGS:
        print(VERSION)
        return
    if ARGS[:1] == ["set-password"]:
        cli_set_password()
        return
    ensure_data_dir()
    setup_runtime()
    load_miners()
    if DEMO and not miners:
        miners.extend([
            {"id": "demo1", "name": "KD Box 1", "host": "192.168.1.87", "port": 22, "user": "root"},
            {"id": "demo2", "name": "KD Box 2", "host": "192.168.1.88", "port": 22, "user": "root"},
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
