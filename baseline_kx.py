#!/usr/bin/env python3
"""Strongest single-kernel baseline (B*) for comparison with LATS v1.

B* = mutual kernel checks (SO_PEERPIDFD observation + allowlist/pin policy on each side)
   + an anonymous, transcript-bound hybrid key exchange run by the checked processes
     (same primitives and key schedule as LATS, but identity claims and observations are
     NOT part of the messages or the transcript)
   + the same end-of-handshake re-observation by the server
   + the same ChaCha20-Poly1305 record layer.
It reuses lats_v1's identity backend, framing, record layer and policies unchanged.

Roles (first argument):
  serve PATH POLICY            server; POLICY as in lats_v1 (default | allow:<script>)
  client PATH PIN|"" OUT KIND  client; KIND = normal | exec-during | exec-after | exec-after-keys | handoff
  relay PATH BACK              forwards bytes (used to show the unknown-key-share)
Each completed session is logged as: role, observed peer script, key fingerprint.
"""
import os, sys, json, hashlib, hmac, socket, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lats_v1 as L
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey


def _name(rec):
    return os.path.basename(rec.get("script") or rec.get("exe") or "")


def _fp(keys):
    return hashlib.sha256(keys[0] + keys[1]).hexdigest()[:16]


def client_hs(s, pin, stop_before_cf=False):
    obs = L.observe_peer(s)                                  # kernel check first, as in localipc-style designs
    if pin and not pin(obs):
        raise L.LATSError("client pin refused the server identity")
    xk = X25519PrivateKey.generate(); kk = MLKEM768PrivateKey.generate()
    ch = {"t": "CH", "nonce": os.urandom(32).hex(), "x25519": xk.public_key().public_bytes_raw().hex(),
          "mlkem768": kk.public_key().public_bytes_raw().hex()}
    ch_b = L.send_msg(s, ch)
    sh, _ = L.recv_msg(s)
    if sh.get("t") == "ALERT":
        raise L.LATSError("server alert: " + str(sh.get("reason")))
    fin_s = bytes.fromhex(sh.pop("finished")); sh_b = L.canon(sh)
    ss = xk.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(sh["x25519"]))) + \
        kk.decapsulate(bytes.fromhex(sh["mlkem768_ct"]))
    prk = L._extract(ss); h1 = L._th(ch_b, sh_b)
    if not hmac.compare_digest(fin_s, hmac.new(L._expand(prk, b"lats-v1 s finished", h1), h1, "sha256").digest()):
        raise L.LATSError("bad server Finished")
    cf_b = L.canon({"t": "CF"}); h2 = L._th(ch_b, sh_b, fin_s, cf_b)
    fin_c = hmac.new(L._expand(prk, b"lats-v1 c finished", h1), h2, "sha256").digest()
    h3 = L._th(h2, fin_c)
    keys = (L._expand(prk, b"lats-v1 c2s", h3), L._expand(prk, b"lats-v1 s2c", h3))
    cf = {"t": "CF", "finished": fin_c.hex()}
    if stop_before_cf:
        return obs, keys, cf
    L.send_msg(s, cf)
    return obs, keys, None


def server_hs(c, pol):
    obs = L.observe_peer(c)
    if not pol(obs, ["mcp.tools:read"]):
        L._alert(c, "policy_denied"); raise L.LATSError("policy denied")
    ch, ch_b = L.recv_msg(c)
    xk = X25519PrivateKey.generate()
    x_ss = xk.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(ch["x25519"])))
    k_ss, ct = MLKEM768PublicKey.from_public_bytes(bytes.fromhex(ch["mlkem768"])).encapsulate()
    prk = L._extract(x_ss + k_ss)
    sh = {"t": "SH", "nonce": os.urandom(32).hex(), "x25519": xk.public_key().public_bytes_raw().hex(), "mlkem768_ct": ct.hex()}
    sh_b = L.canon(sh); h1 = L._th(ch_b, sh_b)
    fin_s = hmac.new(L._expand(prk, b"lats-v1 s finished", h1), h1, "sha256").digest()
    sh["finished"] = fin_s.hex(); L.send_msg(c, sh)
    cf, _ = L.recv_msg(c)
    cf_b = L.canon({"t": "CF"}); h2 = L._th(ch_b, sh_b, fin_s, cf_b)
    fin_c = bytes.fromhex(cf["finished"])
    if not hmac.compare_digest(fin_c, hmac.new(L._expand(prk, b"lats-v1 c finished", h1), h2, "sha256").digest()):
        raise L.LATSError("bad client Finished")
    if L.core(L.observe_peer(c)) != L.core(obs):            # same end-of-handshake re-check as LATS step 8
        raise L.LATSError("client changed during the handshake")
    h3 = L._th(h2, fin_c)
    return obs, (L._expand(prk, b"lats-v1 c2s", h3), L._expand(prk, b"lats-v1 s2c", h3))


def serve(path, polname):
    pol = L.policy_by_name(polname)
    if os.path.exists(path):
        os.unlink(path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(path); os.chmod(path, 0o777); s.listen(64)
    log = open(path + ".log", "a"); print("ready", flush=True)
    while True:
        c, _ = s.accept(); c.settimeout(10); why = "served"
        try:
            obs, keys = server_hs(c, pol)
            log.write(json.dumps({"role": "server", "peer": _name(obs), "key": _fp(keys)}) + "\n"); log.flush()
            ch = L.server_channel(c, keys); c.settimeout(None)
            while True:
                try:
                    d = ch.recv()
                except L.LATSError as e:
                    if str(e) != "peer closed":
                        why = "refused: " + str(e)
                    break
                ch.send(d)
        except Exception as e:
            why = "error " + str(e)[:100]
        finally:
            log.write(json.dumps({"role": "server", "end": why}) + "\n"); log.flush(); c.close()


def client(path, pin_script, out, kind):
    pin = L.make_pin(pin_script) if pin_script else None
    res = {"result": "refused", "reason": "", "server_seen": "", "key": ""}
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
        obs, keys, pending = client_hs(s, pin, stop_before_cf=(kind == "exec-during"))
        res["server_seen"] = _name(obs); res["key"] = _fp(keys)
        kh = json.dumps([k.hex() for k in keys] + [0, 0])
        if kind == "exec-during":
            s.set_inheritable(True)
            os.execv(sys.executable, L._other("finish-cf", str(s.fileno()), json.dumps(pending), kh, out or ""))
        ch = L.client_channel(s, keys)
        if kind in ("exec-after", "exec-after-keys", "handoff"):
            ch.send(b"x" * 64); ch.recv()
            kh = json.dumps([k.hex() for k in keys] + [ch.ns, ch.nr]) if kind == "exec-after-keys" else ""
            if kind.startswith("exec-after"):
                s.set_inheritable(True)
                os.execv(sys.executable, L._other("exec-child", str(s.fileno()), kh, out or ""))
            subprocess.run(L._other("exec-child", str(s.fileno()), "", out or ""), pass_fds=(s.fileno(),), timeout=15)
            return
        ch.send(b"x" * 64); ch.recv(); res["result"] = "accepted"
    except Exception as e:
        res["reason"] = str(e)[:160]
    L._emit(res, out)


def proxy(front, back):
    """Honest proxy: terminates a B* session with the client and opens its own to the server."""
    import threading
    if os.path.exists(front):
        os.unlink(front)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(front); os.chmod(front, 0o777); s.listen(16)
    print("ready", flush=True)
    while True:
        c, _ = s.accept()
        try:
            _, kd = server_hs(c, L.policy_default)
            u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); u.connect(back)
            _, ku, _ = client_hs(u, None)
            a_, b_ = L.server_channel(c, kd), L.client_channel(u, ku)
            threading.Thread(target=L._rec_pipe, args=(a_, b_), daemon=True).start()
            threading.Thread(target=L._rec_pipe, args=(b_, a_), daemon=True).start()
        except Exception:
            c.close()


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[0] == "serve":
        serve(a[1], a[2])
    elif a[0] == "client":
        client(a[1], a[2] or None, a[3], a[4] if len(a) > 4 else "normal")
    elif a[0] == "relay":
        L.relay("forward", a[1], a[2])
    elif a[0] == "proxy":
        proxy(a[1], a[2])
    else:
        L.main(a)                       # finish-cf / exec-child helpers reuse lats_v1's roles
