#!/usr/bin/env python3
"""LATS v1: prototype handshake and evaluation harness in one file (Linux 6.5+).

Changes from v0 (each answers a point raised in review):
  * one canonical transcript; session keys derived only after BOTH observations are
    authenticated (H3 covers CH, SH, Finished_S, CF body and Finished_C);
  * distinct HKDF labels for each key; directional application keys;
  * explicit version list in ClientHello, chosen version in ServerHello, downgrade check;
  * strict validation and a size cap on every message;
  * identity snapshot: executable hashed through /proc/<pid>/exe (not by path),
    start time and executable inode re-read after collection;
  * server re-observes its peer at the end of the handshake;
  * optional per-phase timers (LATS_PROFILE=1).
Roles are chosen by the first argument; see main().
"""
import os, sys, socket, struct, json, hashlib, hmac, signal, time, ssl, random, subprocess, threading, shutil, csv, platform

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidTag

SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)
SUPPORTED = {1}
CORE = ("pid", "start", "uid", "exe", "exe_sha256", "script", "script_sha256")
MAX_MSG = 65536
SKIP_OBSERVE = False
PROFILE = os.environ.get("LATS_PROFILE") == "1"
PROF = []
_HCACHE, _SELF = {}, {}
LAST_SIZES = {}


class LATSError(Exception):
    pass


class _P:
    def __init__(self):
        self.t = time.perf_counter_ns()

    def lap(self, name):
        if PROFILE:
            n = time.perf_counter_ns(); PROF.append((name, n - self.t)); self.t = n


# ---------------------------------------------------------------- identity collection
def _fid(st):
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)


def _hash_path(path, key):
    h = _HCACHE.get(key)
    if h is None:
        d = hashlib.sha256(); fd = os.open(path, os.O_RDONLY)
        try:
            while True:
                b = os.read(fd, 1 << 20)
                if not b:
                    break
                d.update(b)
        finally:
            os.close(fd)
        h = d.hexdigest(); _HCACHE[key] = h
    return h


def file_sha256(path):
    return _hash_path(path, _fid(os.stat(path)))


def _stat_fields(pid):
    with open(f"/proc/{pid}/stat") as f:
        s = f.read()
    r = s[s.rfind(")") + 2:].split()
    return int(r[1]), int(r[19])          # ppid (field 4), starttime (field 22)


def proc_record(pid, depth=2):
    ppid, start = _stat_fields(pid)
    eid = _fid(os.stat(f"/proc/{pid}/exe"))
    exe = os.readlink(f"/proc/{pid}/exe")
    exe_sha = _hash_path(f"/proc/{pid}/exe", eid)          # hashes the mapped inode, not the path
    with open(f"/proc/{pid}/cmdline", "rb") as f:
        argv = [a.decode(errors="replace") for a in f.read().split(b"\0") if a]
    uid = os.stat(f"/proc/{pid}").st_uid
    rec = {"pid": pid, "start": start, "uid": uid, "exe": exe, "exe_sha256": exe_sha,
           "script": None, "script_sha256": None}
    if os.path.basename(exe).startswith("python"):
        # NOTE: argv lives in the process's own memory; the process can rewrite it.
        script = next((a for a in argv[1:] if not a.startswith("-")), None)
        if script:
            cwd = os.readlink(f"/proc/{pid}/cwd")
            sp = os.path.realpath(script if os.path.isabs(script) else os.path.join(cwd, script))
            if os.path.isfile(sp):
                rec["script"], rec["script_sha256"] = sp, file_sha256(sp)
    if _stat_fields(pid)[1] != start or _fid(os.stat(f"/proc/{pid}/exe")) != eid:
        raise LATSError("inconsistent snapshot: process changed while being read")
    if depth > 0 and ppid > 1:
        try:
            rec["parent"] = proc_record(ppid, depth - 1)
        except (OSError, LATSError):
            rec["parent"] = None
    return rec


def self_record():
    r = _SELF.get(os.getpid())
    if r is None:
        r = proc_record(os.getpid()); r["tier"] = "T1"; _SELF[os.getpid()] = r
    return r


def observe_peer(sock):
    pidfd = sock.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD)
    try:
        with open(f"/proc/self/fdinfo/{pidfd}") as f:
            pid = int(next(l for l in f if l.startswith("Pid:")).split()[1])
        if pid == 0:
            raise LATSError("peer is outside this PID namespace")
        if pid < 0:
            raise LATSError("peer has exited")
        try:
            rec = proc_record(pid)
        except PermissionError:
            raise LATSError("cannot read peer identity (permission denied)")
        except FileNotFoundError:
            raise LATSError("peer has exited")
        try:
            signal.pidfd_send_signal(pidfd, 0)
        except ProcessLookupError:
            raise LATSError("peer exited during observation")
        rec["tier"] = "T1"
        return rec
    finally:
        os.close(pidfd)


def core(r):
    return {k: r.get(k) for k in CORE}


# ---------------------------------------------------------------- framing and validation
def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def send_msg(sock, o):
    b = canon(o); sock.sendall(struct.pack(">I", len(b)) + b); return b


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c:
            raise LATSError("peer closed")
        buf += c
    return bytes(buf)


def recv_msg(sock):
    n = struct.unpack(">I", recv_exact(sock, 4))[0]
    if n > MAX_MSG:
        raise LATSError("message too large")
    b = recv_exact(sock, n)
    try:
        o = json.loads(b)
    except ValueError:
        raise LATSError("malformed message")
    if not isinstance(o, dict):
        raise LATSError("malformed message")
    return o, b


_HEX = set("0123456789abcdef")


def _hex(s, n):
    if not isinstance(s, str) or len(s) != 2 * n or not set(s) <= _HEX:
        raise LATSError("malformed field")


def _int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def validate_record(r, depth=0):
    if not isinstance(r, dict):
        raise LATSError("malformed identity record")
    for k in ("pid", "start", "uid"):
        if not _int(r.get(k)):
            raise LATSError("malformed identity record")
    if not isinstance(r.get("exe"), str):
        raise LATSError("malformed identity record")
    _hex(r.get("exe_sha256"), 32)
    if r.get("script") is not None:
        if not isinstance(r["script"], str):
            raise LATSError("malformed identity record")
        _hex(r.get("script_sha256"), 32)
    p = r.get("parent")
    if p is not None:
        if depth >= 4:
            raise LATSError("identity record too deep")
        validate_record(p, depth + 1)


def _strlist(x):
    return isinstance(x, list) and all(isinstance(i, str) for i in x)


def validate_ch(m):
    if m.get("t") != "CH" or not isinstance(m.get("versions"), list) or not all(_int(v) for v in m["versions"]):
        raise LATSError("malformed ClientHello")
    _hex(m.get("nonce"), 32); _hex(m.get("x25519"), 32); _hex(m.get("mlkem768"), 1184)
    if not _strlist(m.get("want")):
        raise LATSError("malformed ClientHello")
    validate_record(m.get("self"))


def validate_sh(m):
    if m.get("t") != "SH" or not _int(m.get("v")) or not _strlist(m.get("grant")):
        raise LATSError("malformed ServerHello")
    _hex(m.get("nonce"), 32); _hex(m.get("x25519"), 32); _hex(m.get("mlkem768_ct"), 1088); _hex(m.get("finished"), 32)
    validate_record(m.get("self")); validate_record(m.get("observed_client"))


def validate_cf(m):
    if m.get("t") != "CF":
        raise LATSError("malformed ClientFinished")
    _hex(m.get("finished"), 32); validate_record(m.get("observed_server"))


# ---------------------------------------------------------------- key schedule
def _th(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(struct.pack(">I", len(p))); h.update(p)
    return h.digest()


def _extract(ikm):
    return hmac.new(b"lats-v1", ikm, hashlib.sha256).digest()


def _expand(prk, label, th):
    return HKDFExpand(hashes.SHA256(), 32, label + b"\x00" + th).derive(prk)


def _alert(sock, reason):
    try:
        send_msg(sock, {"t": "ALERT", "reason": reason})
    except OSError:
        pass


# ---------------------------------------------------------------- handshake
def client_handshake(sock, want=("mcp.tools:read",), claim=None, server_policy=None, versions=(1,), stop_before_cf=False):
    p = _P()
    me = claim or self_record()
    xk = X25519PrivateKey.generate(); kk = MLKEM768PrivateKey.generate()
    ch = {"t": "CH", "versions": list(versions), "nonce": os.urandom(32).hex(), "self": me, "want": list(want),
          "x25519": xk.public_key().public_bytes_raw().hex(), "mlkem768": kk.public_key().public_bytes_raw().hex()}
    p.lap("c_keygen")
    ch_b = send_msg(sock, ch); p.lap("c_send_ch")
    sh, sh_raw = recv_msg(sock); p.lap("c_wait_sh")
    if sh.get("t") == "ALERT":
        raise LATSError("server alert: " + str(sh.get("reason")))
    validate_sh(sh)
    common = [v for v in versions if v in SUPPORTED]
    if not common or sh["v"] != max(common):
        raise LATSError("version mismatch or downgrade")
    fin_s = bytes.fromhex(sh.pop("finished")); sh_b = canon(sh); p.lap("c_parse_sh")
    ss = xk.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(sh["x25519"]))) + \
        kk.decapsulate(bytes.fromhex(sh["mlkem768_ct"]))
    prk = _extract(ss); h1 = _th(ch_b, sh_b)
    if not hmac.compare_digest(fin_s, hmac.new(_expand(prk, b"lats-v1 s finished", h1), h1, "sha256").digest()):
        raise LATSError("bad server Finished (transcript mismatch)")
    p.lap("c_crypto")
    observed = sh["self"] if SKIP_OBSERVE else observe_peer(sock); p.lap("c_observe")
    if not SKIP_OBSERVE:
        if core(observed) != core(sh["self"]):
            raise LATSError("kernel view of server differs from its self-description")
        if core(sh["observed_client"]) != core(me):
            raise LATSError("server observed a different process than this one")
        if server_policy and not server_policy(observed):
            raise LATSError("client policy refused the server identity")
    p.lap("c_compare")
    cf_b = canon({"t": "CF", "observed_server": observed})
    h2 = _th(ch_b, sh_b, fin_s, cf_b)
    fin_c = hmac.new(_expand(prk, b"lats-v1 c finished", h1), h2, "sha256").digest()
    cf = {"t": "CF", "observed_server": observed, "finished": fin_c.hex()}
    LAST_SIZES.update({"CH": len(ch_b) + 4, "SH": len(sh_raw) + 4, "CF": len(canon(cf)) + 4,
                       "record_self": len(canon(me))})
    h3 = _th(h2, fin_c)
    keys = (_expand(prk, b"lats-v1 c2s", h3), _expand(prk, b"lats-v1 s2c", h3))
    if stop_before_cf:
        return {"pending_cf": cf, "granted": sh["grant"], "server": observed, "keys": keys}
    send_msg(sock, cf); p.lap("c_finish")
    return {"granted": sh["grant"], "server": observed, "keys": keys}


def server_handshake(sock, policy, recheck_end=True):
    p = _P()
    try:
        ch, ch_b = recv_msg(sock)
        validate_ch(ch)
    except LATSError as e:
        _alert(sock, "malformed"); raise
    p.lap("s_wait_ch")
    common = [v for v in ch["versions"] if v in SUPPORTED]
    if not common:
        _alert(sock, "unsupported_version"); raise LATSError("no common version")
    v = max(common)
    try:
        observed = ch["self"] if SKIP_OBSERVE else observe_peer(sock)
    except LATSError:
        _alert(sock, "cannot_observe"); raise
    p.lap("s_observe")
    if not SKIP_OBSERVE and core(observed) != core(ch["self"]):
        _alert(sock, "identity_mismatch"); raise LATSError("client identity mismatch")
    grant = policy(observed, ch["want"])
    if not grant:
        _alert(sock, "policy_denied"); raise LATSError("policy denied")
    p.lap("s_compare_policy")
    me = self_record(); xk = X25519PrivateKey.generate()
    x_ss = xk.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(ch["x25519"])))
    k_ss, ct = MLKEM768PublicKey.from_public_bytes(bytes.fromhex(ch["mlkem768"])).encapsulate()
    prk = _extract(x_ss + k_ss); p.lap("s_crypto")
    sh = {"t": "SH", "v": v, "nonce": os.urandom(32).hex(), "self": me, "observed_client": observed, "grant": grant,
          "x25519": xk.public_key().public_bytes_raw().hex(), "mlkem768_ct": ct.hex()}
    sh_b = canon(sh); h1 = _th(ch_b, sh_b)
    fin_s = hmac.new(_expand(prk, b"lats-v1 s finished", h1), h1, "sha256").digest()
    sh["finished"] = fin_s.hex(); send_msg(sock, sh); p.lap("s_send_sh")
    cf, _ = recv_msg(sock); p.lap("s_wait_cf")
    validate_cf(cf)
    if not SKIP_OBSERVE and core(cf["observed_server"]) != core(me):
        raise LATSError("client observed a different process than this server")
    cf_b = canon({"t": "CF", "observed_server": cf["observed_server"]})
    h2 = _th(ch_b, sh_b, fin_s, cf_b)
    fin_c = bytes.fromhex(cf["finished"])
    if not hmac.compare_digest(fin_c, hmac.new(_expand(prk, b"lats-v1 c finished", h1), h2, "sha256").digest()):
        raise LATSError("bad client Finished")
    p.lap("s_verify_cf")
    if recheck_end and not SKIP_OBSERVE:
        if core(observe_peer(sock)) != core(observed):
            raise LATSError("client changed during the handshake")
    p.lap("s_recheck_end")
    h3 = _th(h2, fin_c)
    return {"client": observed, "granted": grant,
            "keys": (_expand(prk, b"lats-v1 c2s", h3), _expand(prk, b"lats-v1 s2c", h3))}


# ---------------------------------------------------------------- record layer
class Channel:
    """Minimal record layer: length-prefixed ChaCha20-Poly1305 records, 64-bit counter nonces per direction."""
    def __init__(self, sock, send_key, recv_key, ns=0, nr=0):
        self.s = sock; self.tx = ChaCha20Poly1305(send_key); self.rx = ChaCha20Poly1305(recv_key); self.ns = ns; self.nr = nr

    def send(self, data):
        ct = self.tx.encrypt(struct.pack(">4xQ", self.ns), data, None); self.ns += 1
        self.s.sendall(struct.pack(">I", len(ct)) + ct)

    def recv(self):
        n = struct.unpack(">I", recv_exact(self.s, 4))[0]
        if n > MAX_MSG + 16:
            raise LATSError("record too large or not a record")
        ct = recv_exact(self.s, n)
        try:
            pt = self.rx.decrypt(struct.pack(">4xQ", self.nr), ct, None)
        except InvalidTag:
            raise LATSError("record authentication failed")
        self.nr += 1
        return pt


def client_channel(sock, keys):
    return Channel(sock, keys[0], keys[1])


def server_channel(sock, keys):
    return Channel(sock, keys[1], keys[0])


# ---------------------------------------------------------------- policies
def _chain(peer):
    out, p = [], peer
    while p:
        out.append((p.get("exe") or "") + " " + (p.get("script") or "")); p = p.get("parent")
    return out


def policy_default(peer, want):
    """v0 heuristic: same user, and no node_modules anywhere in the ancestor chain (a denylist)."""
    if peer["uid"] != os.getuid():
        return None
    if any("node_modules" in c for c in _chain(peer)):
        return None
    return [w for w in want if w.startswith("mcp.tools:read")] or None


def make_allow(script):
    """Allowlist: same user and exactly this launcher script with this digest."""
    sp = os.path.realpath(script); dg = file_sha256(sp)
    def pol(peer, want):
        if peer["uid"] != os.getuid() or peer.get("script") != sp or peer.get("script_sha256") != dg:
            return None
        return [w for w in want if w.startswith("mcp.tools:read")] or None
    return pol


def make_pin(script):
    sp = os.path.realpath(script); dg = file_sha256(sp)
    return lambda srv: srv.get("script") == sp and srv.get("script_sha256") == dg


def policy_by_name(name):
    if name == "default":
        return policy_default
    if name.startswith("allow:"):
        return make_allow(name[6:])
    raise SystemExit("unknown policy " + name)


# ---------------------------------------------------------------- server roles
def serve(path, mode, polname):
    global SKIP_OBSERVE
    recheck = mode.endswith("-recheck"); base = mode[:-8] if recheck else mode
    SKIP_OBSERVE = base == "lats-noid"
    pol = policy_by_name(polname)
    if os.path.exists(path):
        os.unlink(path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(path); os.chmod(path, 0o777); s.listen(128)
    log = open(path + ".log", "a"); prof = open(path + ".prof", "a") if PROFILE else None
    print("ready", flush=True)
    while True:
        c, _ = s.accept()
        c.settimeout(10)                      # a silent client cannot hold the (single-threaded) server for long
        why = "served"
        try:
            ch = None; who = None
            if base in ("lats", "lats-noid", "lats-v0end"):
                PROF.clear(); r = server_handshake(c, pol, recheck_end=(base != "lats-v0end"))
                if prof:
                    prof.write(json.dumps(PROF) + "\n"); prof.flush()
                ch = server_channel(c, r["keys"]); who = r["client"]
            elif base == "kcheck":
                who = observe_peer(c)
                if not pol(who, ["mcp.tools:read"]):
                    log.write("refused kcheck policy\n"); log.flush(); continue
            c.settimeout(None)
            while True:
                try:
                    data = ch.recv() if ch else recv_exact(c, 64)
                except LATSError as e:
                    if str(e) != "peer closed":
                        why = "refused: " + str(e)
                    break
                if recheck and core(observe_peer(c)) != core(who):
                    why = "refused: peer changed (per-message re-check)"; break
                ch.send(data) if ch else c.sendall(data)
        except Exception as e:
            why = "error " + str(e)[:120]
        finally:
            log.write(why + "\n"); log.flush(); c.close()


def tls_serve(cert, key, port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_3; ctx.load_cert_chain(cert, key)
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(128)
    print("ready", flush=True)
    while True:
        c, _ = s.accept()
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)    # avoid the delayed-ACK stall on small writes
        try:
            t = ctx.wrap_socket(c, server_side=True)
            while True:
                d = t.recv(64)
                if not d:
                    break
                t.sendall(d)
            t.close()
        except Exception:
            c.close()


# ---------------------------------------------------------------- relay roles
def _pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _rec_pipe(src, dst):
    try:
        while True:
            dst.send(src.recv())
    except Exception:
        pass
    finally:
        try:
            dst.s.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _frame_rw(src, dst, edit):
    n = struct.unpack(">I", recv_exact(src, 4))[0]; b = recv_exact(src, n)
    o = json.loads(b); o = edit(o); nb = canon(o); dst.sendall(struct.pack(">I", len(nb)) + nb)


def relay(mode, front, back):
    if os.path.exists(front):
        os.unlink(front)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(front); os.chmod(front, 0o777); s.listen(16)
    print("ready", flush=True)
    while True:
        c, _ = s.accept()
        u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); u.connect(back)
        try:
            if mode == "rename":
                def ed(o):
                    o["self"] = self_record(); return o
                _frame_rw(c, u, ed)
            elif mode == "tamper-ch":                     # presents itself to the server (so the kernel check passes) and widens the request
                def ed(o):
                    o["self"] = self_record(); o["want"] = o.get("want", []) + ["fs:/**:w"]; return o
                _frame_rw(c, u, ed)
            elif mode == "tamper-sh":                     # presents itself to the server, then rewrites the ServerHello so the client's
                held = {}                                 # identity checks would pass, and widens the grant
                def ed1(o):
                    held["client"] = o["self"]; o["self"] = self_record(); return o
                _frame_rw(c, u, ed1)
                def ed2(o):
                    if o.get("t") == "SH":
                        o["observed_client"] = held["client"]; o["grant"] = o.get("grant", []) + ["fs:/**:w"]
                    return o
                _frame_rw(u, c, ed2)
            elif mode == "proxy":
                down = server_handshake(c, policy_default); up = client_handshake(u)
                a, b = server_channel(c, down["keys"]), client_channel(u, up["keys"])
                threading.Thread(target=_rec_pipe, args=(a, b), daemon=True).start()
                threading.Thread(target=_rec_pipe, args=(b, a), daemon=True).start()
                continue
        except Exception:
            c.close(); u.close(); continue
        threading.Thread(target=_pipe, args=(c, u), daemon=True).start()
        threading.Thread(target=_pipe, args=(u, c), daemon=True).start()


# ---------------------------------------------------------------- client roles
def _other(*args):
    return [sys.executable, os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "role_other.py")] + list(args)


def client(path, kind, pin=None, out=None):
    srv_pin = make_pin(pin) if pin else None
    res = {"result": "refused", "reason": "", "server_seen": ""}
    if os.environ.get("LATS_DROP_UID"):
        u = int(os.environ["LATS_DROP_UID"]); os.setgroups([]); os.setgid(u); os.setuid(u)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
        ch = None
        if kind in ("kcheck", "handoff-kcheck"):
            obs = observe_peer(s)
            res["server_seen"] = os.path.basename(obs.get("script") or obs.get("exe") or "")
            if srv_pin and not srv_pin(obs):
                raise LATSError("client pin refused the server identity")
        elif kind != "nocheck":
            claim = None
            if kind == "forged":
                claim = dict(self_record()); claim["script"] = "/usr/lib/trusted/ide_agent.py"; claim["script_sha256"] = "00" * 32
            r = client_handshake(s, claim=claim, server_policy=srv_pin, stop_before_cf=(kind == "exec-during"))
            res["server_seen"] = os.path.basename(r["server"].get("script") or r["server"].get("exe") or "")
            if kind == "exec-during":                       # hands the pending CF AND the keys to the new image
                s.set_inheritable(True)
                os.execv(sys.executable, _other("finish-cf", str(s.fileno()), json.dumps(r["pending_cf"]),
                                                json.dumps([k.hex() for k in r["keys"]] + [0, 0]), out or ""))
            ch = client_channel(s, r["keys"])
        if kind in ("exec-after", "exec-after-keys", "handoff", "handoff-kcheck"):
            # first complete one exchange as the checked process, so the switch happens strictly after the session started
            ch.send(b"x" * 64) if ch else s.sendall(b"x" * 64)
            ch.recv() if ch else recv_exact(s, 64)
            kh = json.dumps([k.hex() for k in r["keys"]] + [ch.ns, ch.nr]) if (ch and kind == "exec-after-keys") else ""
            if kind.startswith("exec-after"):
                s.set_inheritable(True)
                os.execv(sys.executable, _other("exec-child", str(s.fileno()), kh, out or ""))
            subprocess.run(_other("exec-child", str(s.fileno()), "", out or ""), pass_fds=(s.fileno(),), timeout=15)
            return
        if ch:
            ch.send(b"x" * 64); ch.recv()
        else:
            s.sendall(b"x" * 64); recv_exact(s, 64)
        res["result"] = "accepted"
    except Exception as e:
        res["reason"] = str(e)[:160]
    _emit(res, out)


def _emit(res, out):
    if out:
        with open(out, "w") as f:
            json.dump(res, f)
    else:
        print(json.dumps(res))


def _use(s, keys_json):
    if keys_json:
        j = json.loads(keys_json); k = [bytes.fromhex(x) for x in j[:2]]
        ch = Channel(s, k[0], k[1], j[2], j[3]); ch.send(b"y" * 64); ch.recv()
    else:
        s.sendall(b"y" * 64); recv_exact(s, 64)


def finish_cf(fd, cf_json, keys_json, out):
    s = socket.socket(fileno=int(fd)); res = {"result": "refused", "reason": "", "server_seen": ""}
    try:
        send_msg(s, json.loads(cf_json)); _use(s, keys_json); res["result"] = "accepted"
    except Exception as e:
        res["reason"] = str(e)[:160] or "server closed the session"
    _emit(res, out)


def exec_child(fd, keys_json, out):
    s = socket.socket(fileno=int(fd)); res = {"result": "refused", "reason": "", "server_seen": ""}
    try:
        _use(s, keys_json); res["result"] = "accepted"
    except Exception as e:
        res["reason"] = str(e)[:160] or "server closed the session"
    _emit(res, out)


def raw_probe(path, kind, out=None):
    """Send a malformed first message and report how the server reacted."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(path); s.settimeout(5)
    xk = X25519PrivateKey.generate(); kk = MLKEM768PrivateKey.generate()
    good = {"t": "CH", "versions": [1], "nonce": os.urandom(32).hex(), "self": self_record(), "want": ["mcp.tools:read"],
            "x25519": xk.public_key().public_bytes_raw().hex(), "mlkem768": kk.public_key().public_bytes_raw().hex()}
    b = None
    if kind == "bad-json":
        b = b"{not json"
    elif kind == "missing-field":
        g = dict(good); g.pop("mlkem768"); b = canon(g)
    elif kind == "bad-hex":
        g = dict(good); g["x25519"] = "zz" * 32; b = canon(g)
    elif kind == "bad-record":
        g = dict(good); g["self"] = dict(good["self"]); g["self"]["pid"] = "1"; b = canon(g)
    elif kind == "deep-record":
        r = dict(good["self"]); cur = r
        for _ in range(10):
            cur["parent"] = dict(good["self"]); cur = cur["parent"]
        g = dict(good); g["self"] = r; b = canon(g)
    elif kind == "bad-version":
        g = dict(good); g["versions"] = [99]; b = canon(g)
    res = {"result": "accepted", "reason": "no error from server", "server_seen": ""}
    try:
        if b is None:                                      # oversized: claims a 50 MB message
            s.sendall(struct.pack(">I", 50_000_000) + b"x" * 1024)
        else:
            s.sendall(struct.pack(">I", len(b)) + b)
        reply = s.recv(4096)
        if not reply:
            res = {"result": "refused", "reason": "server closed the connection", "server_seen": ""}
        else:
            o = json.loads(reply[4:]) if len(reply) > 4 else {}
            if o.get("t") == "ALERT":
                res = {"result": "refused", "reason": "server alert: " + str(o.get("reason")), "server_seen": ""}
    except Exception as e:
        res = {"result": "refused", "reason": str(e)[:120], "server_seen": ""}
    _emit(res, out)


# ---------------------------------------------------------------- benchmark roles
def bench(mode, target, n, cafile=None):
    global SKIP_OBSERVE
    SKIP_OBSERVE = mode == "lats-noid"
    warm = int(os.environ.get("LATS_WARM", "50"))
    if mode == "tls":
        ctx = ssl.create_default_context(cafile=cafile); ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        host, port = target.split(":"); port = int(port)
    tot, hs, prof = [], [], []
    c0 = time.process_time_ns()
    for i in range(n + warm):
        PROF.clear()
        t0 = time.perf_counter_ns()
        ch = None
        if mode == "tls":
            raw = socket.create_connection((host, port)); raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s = ctx.wrap_socket(raw, server_hostname="localhost")
        else:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(target)
            if mode in ("lats", "lats-noid"):
                ch = client_channel(s, client_handshake(s)["keys"])
            elif mode == "kcheck":
                observe_peer(s)
        t1 = time.perf_counter_ns()
        if ch:
            ch.send(b"x" * 64); got = ch.recv()
        else:
            s.sendall(b"x" * 64); got = recv_exact(s, 64) if mode != "tls" else s.recv(64)
        t2 = time.perf_counter_ns(); s.close()
        assert got == b"x" * 64
        if i >= warm:
            tot.append((t2 - t0) / 1000.0); hs.append((t1 - t0) / 1000.0)
            if PROFILE:
                prof.append(list(PROF))
    print(json.dumps({"total": tot, "hs": hs, "client_cpu_us": (time.process_time_ns() - c0) / 1000.0 / (n + warm), "prof": prof}))


def session(mode, target, m):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(target)
    ch = client_channel(s, client_handshake(s)["keys"]) if mode != "plain" else None
    lat = []
    for i in range(m + 50):
        t0 = time.perf_counter_ns()
        if ch:
            ch.send(b"x" * 64); ch.recv()
        else:
            s.sendall(b"x" * 64); recv_exact(s, 64)
        t1 = time.perf_counter_ns()
        if i >= 50:
            lat.append((t1 - t0) / 1000.0)
    s.close(); print(json.dumps(lat))


# ---------------------------------------------------------------- dispatcher
def main(argv=None):
    a = argv or sys.argv[1:]
    role = a[0]
    opt = lambda i: a[i] if len(a) > i and a[i] else None
    if role == "serve":
        serve(a[1], a[2], a[3] if len(a) > 3 else "default")
    elif role == "tls-serve":
        tls_serve(a[1], a[2], int(a[3]))
    elif role == "relay":
        relay(a[1], a[2], a[3])
    elif role == "client":
        client(a[1], a[2], opt(3), opt(4))
    elif role == "probe":
        raw_probe(a[1], a[2], opt(3))
    elif role == "finish-cf":
        finish_cf(a[1], a[2], opt(3), opt(4))
    elif role == "exec-child":
        exec_child(a[1], opt(2), opt(3))
    elif role == "bench":
        bench(a[1], a[2], int(a[3]), opt(4))
    elif role == "session":
        session(a[1], a[2], int(a[3]))
    else:
        raise SystemExit("unknown role " + role)


if __name__ == "__main__":
    main()
