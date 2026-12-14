#!/usr/bin/env python3
"""Run the LATS v1 evaluation on this machine: attacks, baseline matrix, latency, profile,
concurrency, long sessions, component costs. Usage: suite.py MACHINE_LABEL OUTDIR [TRIALS N]"""
import os, sys, json, time, random, shutil, subprocess, socket, csv, platform, signal, tempfile
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
LABEL, OUT = sys.argv[1], os.path.abspath(sys.argv[2])
TRIALS = int(sys.argv[3]) if len(sys.argv) > 3 else 5
N = int(sys.argv[4]) if len(sys.argv) > 4 else 1000
os.makedirs(OUT, exist_ok=True)
D = tempfile.mkdtemp(prefix="lats_run_", dir="/tmp"); os.chmod(D, 0o755)
PY = sys.executable
OUTD = os.path.join(D, "out"); os.makedirs(OUTD); os.chmod(OUTD, 0o777)
shutil.copy(os.path.join(HERE, "lats_v1.py"), D)

LAUNCH = "# LATS role launcher: {role}\nimport os, sys\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\nimport lats_v1\nlats_v1.main()\n"
for role in ("client", "server", "relay", "impostor", "other", "bench"):
    with open(os.path.join(D, f"role_{role}.py"), "w") as f:
        f.write(LAUNCH.format(role=role))
R = {r: os.path.join(D, f"role_{r}.py") for r in ("client", "server", "relay", "impostor", "other", "bench")}

# malicious helpers -----------------------------------------------------------------------
NM = os.path.join(D, "node_modules", "evil-pkg"); os.makedirs(NM)
with open(os.path.join(NM, "postinstall.py"), "w") as f:
    f.write(f"import sys; sys.path.insert(0, {D!r}); import lats_v1\nlats_v1.client(sys.argv[1], 'lats', None, sys.argv[2])\n")
PAYLOAD = os.path.join("/tmp", f"lats_payload_{os.getpid()}.py")
with open(os.path.join(NM, "postinstall_detach.py"), "w") as f:
    f.write(f"""import sys, subprocess, shutil
src = '''import sys, time; time.sleep(0.6); sys.path.insert(0, {D!r}); import lats_v1
lats_v1.client(sys.argv[1], 'lats', None, sys.argv[2])
'''
open({PAYLOAD!r}, 'w').write(src)
subprocess.Popen([sys.executable, {PAYLOAD!r}, sys.argv[1], sys.argv[2]], start_new_session=True,
                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
""")
with open(os.path.join(D, "evil_argv.py"), "w") as f:
    f.write(f"""import ctypes, sys
with open('/proc/self/stat') as fh: s = fh.read()
r = s[s.rfind(')') + 2:].split(); a0, a1 = int(r[45]), int(r[46])      # arg_start, arg_end (fields 48, 49)
new = (sys.executable + '\\0' + {R['client']!r} + '\\0client\\0').encode()
assert len(new) <= a1 - a0, 'not enough room'
ctypes.memmove(a0, new + b'\\0' * (a1 - a0 - len(new)), a1 - a0)
sys.path.insert(0, {D!r}); import lats_v1
lats_v1.client(sys.argv[1], sys.argv[3], None, sys.argv[2])
""")
INJ = os.path.join(D, "inject"); os.makedirs(INJ)
MARK = os.path.join(OUTD, "injected.marker")
with open(os.path.join(INJ, "sitecustomize.py"), "w") as f:
    f.write(f"open({MARK!r}, 'w').write('attacker code ran inside the trusted client')\n")
for root, dirs, files in os.walk(D):
    for d_ in dirs: os.chmod(os.path.join(root, d_), 0o755 if d_ != "out" else 0o777)
    for f_ in files: os.chmod(os.path.join(root, f_), 0o644)

procs = []
LAST_SRV = [None]
def start(args, env=None, ready=True):
    e = dict(os.environ); e.update(env or {})
    p = subprocess.Popen([PY] + args, cwd=D, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=e)
    procs.append(p)
    if ready:
        line = p.stdout.readline()
        assert line.strip() == "ready", (args, line, p.stderr.read() if p.poll() is not None else "")
    return p

def sock(name): return os.path.join(D, name + ".sock")

def run_client(args, env=None, pre=None, timeout=20, outname=None, wait_file=False):
    socks = [a for a in args if a.endswith(".sock")]
    LAST_SRV[0] = os.path.basename(socks[0])[:-5] if socks else None
    out = os.path.join(OUTD, (outname or f"r{random.randrange(1 << 30)}") + ".json")
    if os.path.exists(out): os.unlink(out)
    e = dict(os.environ); e.update(env or {})
    cmd = (pre or []) + [PY] + [a.replace("{OUT}", out) for a in args]
    try:
        subprocess.run(cmd, cwd=D, env=e, timeout=timeout, capture_output=True)
    except subprocess.TimeoutExpired:
        return {"result": "timeout", "reason": "client timed out", "server_seen": ""}
    if wait_file:
        for _ in range(100):
            if os.path.exists(out): break
            time.sleep(0.1)
    if not os.path.exists(out):
        return {"result": "error", "reason": "client produced no result", "server_seen": ""}
    with open(out) as f: return json.load(f)

def srv_log_tail(name):
    if name.startswith("rl_"): name = name.split("_", 2)[2]
    if name.startswith("chain2"): name = "lats" if name == "chain2" else "k_def"
    try:
        return open(sock(name) + ".log").read().strip().splitlines()[-1]
    except Exception:
        return ""

# ------------------------------------------------------------------------------- servers
start([R["server"], "serve", sock("lats"), "lats", "default"])
start([R["server"], "serve", sock("lats_allow"), "lats", "allow:" + R["client"]])
start([R["server"], "serve", sock("lats_recheck"), "lats-recheck", "default"])
start([R["server"], "serve", sock("lats_v0end"), "lats-v0end", "default"])
start([R["server"], "serve", sock("k_def"), "kcheck", "default"])
start([R["server"], "serve", sock("k_allow"), "kcheck", "allow:" + R["client"]])
start([R["server"], "serve", sock("k_recheck"), "kcheck-recheck", "default"])
start([R["impostor"], "serve", sock("imp_lats"), "lats", "default"])
start([R["impostor"], "serve", sock("imp_k"), "kcheck", "default"])
start([R["server"], "serve", sock("plain"), "plain", "default"])
start([R["server"], "serve", sock("lats_noid"), "lats-noid", "default"])
for mode, back in (("forward", "lats"), ("rename", "lats"), ("proxy", "lats"), ("tamper-ch", "lats"), ("tamper-sh", "lats"),
                   ("forward", "lats_allow"), ("proxy", "lats_allow"), ("forward", "k_def"), ("forward", "k_allow")):
    start([R["relay"], "relay", mode, sock(f"rl_{mode}_{back}"), sock(back)])
start([R["relay"], "relay", "forward", sock("chain2"), sock("rl_forward_lats")])
start([R["relay"], "relay", "forward", sock("chain2k"), sock("rl_forward_k_def")])

# ------------------------------------------------------------------------------- attacks
A = []
def att(i, scen, config, expected, res, note=""):
    time.sleep(0.3)
    srv = res.get("server_log") or (srv_log_tail(LAST_SRV[0]) if LAST_SRV[0] else "")
    A.append({"id": i, "scenario": scen, "config": config, "expected": expected, "result": res["result"],
              "detail": res.get("reason", ""), "server_log": srv, "client_sees": res.get("server_seen", ""), "note": note})

def C(path, kind="lats", pin=""):
    return [R["client"], "client", path, kind, pin, "{OUT}"]
att(1, "Legitimate client", "LATS, default policy", "accepted", run_client(C(sock("lats"))))
att(2, "Same-host relay forwarding every byte", "LATS, default policy", "refused", run_client(C(sock("rl_forward_lats"))))
att(3, "Relay replaces the client's self-description with its own", "LATS, default policy", "refused", run_client(C(sock("rl_rename_lats"))))
att(4, "Two forwarding relays in a chain", "LATS, default policy", "refused", run_client(C(sock("chain2"))))
att(5, "Relay presents itself and widens the ClientHello request", "LATS, default policy", "refused", run_client(C(sock("rl_tamper-ch_lats"))))
att(6, "Relay presents itself, rewrites ServerHello to pass the client's checks, widens the grant", "LATS, default policy", "refused", run_client(C(sock("rl_tamper-sh_lats"))))
att(7, "Honest proxy: relay runs its own LATS sessions as itself", "LATS, no pins", "accepted", run_client(C(sock("rl_proxy_lats"))),
    "client is told it is talking to the relay")
att(8, "Honest proxy", "LATS, client pin + server allowlist", "refused", run_client(C(sock("rl_proxy_lats_allow"), pin=R["server"])))
att(9, "Forged self-description (claims a trusted agent script)", "LATS, default policy", "refused", run_client(C(sock("lats"), "forged")))
att(10, "Impostor server, client pins the server", "LATS", "refused", run_client(C(sock("imp_lats"), pin=R["server"])))
att(11, "Impostor server, no client pin", "LATS", "accepted", run_client(C(sock("imp_lats"))), "impostor's real identity is visible to the client")
att(12, "Install hook under node_modules", "LATS, default (denylist) policy", "refused",
    run_client([os.path.join(NM, "postinstall.py"), sock("lats"), "{OUT}"]))
r = run_client([os.path.join(NM, "postinstall_detach.py"), sock("lats"), "{OUT}"], outname="detach1", wait_file=True)
att(13, "Install hook that copies itself out and detaches", "LATS, default (denylist) policy", "accepted (bypass)", r)
r = run_client([os.path.join(NM, "postinstall_detach.py"), sock("lats_allow"), "{OUT}"], outname="detach2", wait_file=True)
att(14, "Install hook that copies itself out and detaches", "LATS, allowlist policy", "refused", r)
att(15, "Malicious Python process rewrites its argv to name the trusted script", "LATS, allowlist on script", "accepted (bypass)",
    run_client([os.path.join(D, "evil_argv.py"), sock("lats_allow"), "{OUT}", "lats", "P" * 400]))
att(16, "Same argv rewrite against mutual kernel checks", "kernel checks, allowlist on script", "accepted (bypass)",
    run_client([os.path.join(D, "evil_argv.py"), sock("k_allow"), "{OUT}", "kcheck", "P" * 400]))
if os.path.exists(MARK): os.unlink(MARK)
r = run_client(C(sock("lats_allow")), env={"PYTHONPATH": INJ})
att(17, "Trusted client started with attacker PYTHONPATH (sitecustomize)", "LATS, allowlist on script", "accepted (limitation)", r,
    "injected code ran inside the authenticated client" if os.path.exists(MARK) else "injection did not run")
att(18, "Client execs another program mid-handshake and hands it the keys", "LATS v1 (re-observe at end)", "refused", run_client(C(sock("lats"), "exec-during")))
att(19, "Client execs another program mid-handshake and hands it the keys", "v0 behaviour (no end re-observe)", "accepted", run_client(C(sock("lats_v0end"), "exec-during")))
att(20, "Client execs another program after the handshake (keys lost)", "LATS, no per-message re-check", "refused", run_client(C(sock("lats"), "exec-after")))
att(21, "Client execs another program after the handshake and hands it the keys", "LATS, no per-message re-check", "accepted", run_client(C(sock("lats"), "exec-after-keys")))
att(22, "Client execs another program after the handshake and hands it the keys", "LATS, re-check every message", "refused", run_client(C(sock("lats_recheck"), "exec-after-keys")))
att(23, "Checked client passes its socket to an unrelated process", "kernel checks, re-check every message", "accepted (bypass)", run_client(C(sock("k_recheck"), "handoff-kcheck")))
att(24, "Checked client passes its socket to an unrelated process", "LATS, no per-message re-check", "refused", run_client(C(sock("lats"), "handoff")))
for j, k in enumerate(("bad-json", "missing-field", "bad-hex", "bad-record", "deep-record", "bad-version", "oversized")):
    r = run_client([R["client"], "probe", sock("lats"), k, "{OUT}"]); time.sleep(0.3); r["server_log"] = srv_log_tail("lats")
    healthy = run_client(C(sock("lats")))["result"] == "accepted"
    att(25 + j, f"Malformed ClientHello: {k}", "LATS", "refused", r, "server still serves legitimate clients" if healthy else "SERVER UNHEALTHY")
nxt = 32
if os.geteuid() == 0:
    r = run_client(C(sock("lats")), env={"LATS_DROP_UID": "65534"})
    att(nxt, "Client running as a different user (uid 65534)", "LATS, default policy", "refused", r)
    r = run_client(C(sock("lats")), pre=["unshare", "--pid", "--fork", "--mount-proc"])
    att(nxt + 1, "Legitimate client in a child PID namespace", "LATS", "refused (fails closed)", r)
else:
    att(nxt, "Client running as a different user", "LATS, default policy", "refused", {"result": "not run", "reason": "harness is not root"})
    att(nxt + 1, "Client in a separate PID namespace", "LATS", "refused", {"result": "not run", "reason": "harness is not root"})

with open(os.path.join(OUT, f"attacks_{LABEL}.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(A[0].keys())); w.writeheader(); w.writerows(A)

# ------------------------------------------------------------------------------- baseline matrix
M = []
cfgs = [("Server-only kernel check, no pins", "k_def", "nocheck", "", "kcheck"),
        ("Mutual kernel checks, no pins", "k_def", "kcheck", "", "kcheck"),
        ("Mutual kernel checks, allowlist + pin", "k_allow", "kcheck", R["server"], "kcheck"),
        ("LATS, no pins", "lats", "lats", "", "lats"),
        ("LATS, allowlist + pin", "lats_allow", "lats", R["server"], "lats")]
for name, srv, kind, pin, fam in cfgs:
    topo = {"Direct": sock(srv),
            "Forwarding relay": sock(f"rl_forward_{srv}"),
            "Two relays in a chain": sock("chain2" if srv == "lats" else "chain2k") if srv in ("lats", "k_def") else None,
            "Relay renames the client": sock("rl_rename_lats") if srv == "lats" else None,
            "Honest proxy": sock(f"rl_proxy_{srv}") if fam == "lats" else None,
            "Impostor server": sock("imp_lats" if fam == "lats" else "imp_k")}
    for t, path in topo.items():
        if path is None or not os.path.exists(path):
            M.append({"config": name, "topology": t, "result": "n/a", "client_sees": "", "detail": "not applicable"}); continue
        r = run_client(C(path, kind, pin))
        M.append({"config": name, "topology": t, "result": r["result"], "client_sees": r.get("server_seen", ""), "detail": r.get("reason", "")})
with open(os.path.join(OUT, f"matrix_{LABEL}.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(M[0].keys())); w.writeheader(); w.writerows(M)
print("attacks and matrix done", flush=True)

# ------------------------------------------------------------------------------- TLS server
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import datetime
key = ec.generate_private_key(ec.SECP256R1()); nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
cert = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(key.public_key()).serial_number(1)
        .not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2030, 1, 1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).sign(key, hashes.SHA256()))
CERT, KEY = os.path.join(D, "c.pem"), os.path.join(D, "k.pem")
open(CERT, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
open(KEY, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
PORT = 47000 + random.randrange(1000)
tls_p = start([R["server"], "tls-serve", CERT, KEY, str(PORT)])

TARGET = {"plain": sock("plain"), "kcheck": sock("k_def"), "lats-noid": sock("lats_noid"), "lats": sock("lats"), "tls": f"127.0.0.1:{PORT}"}
def bench(mode, n, env=None, warm=50):
    e = dict(os.environ); e["LATS_WARM"] = str(warm); e.update(env or {})
    args = [PY, R["bench"], "bench", mode, TARGET[mode], str(n)] + ([CERT] if mode == "tls" else [])
    out = subprocess.run(args, cwd=D, env=e, capture_output=True, text=True, timeout=1800)
    assert out.returncode == 0, out.stderr[-2000:]
    return json.loads(out.stdout)

# ------------------------------------------------------------------------------- latency
modes = ["plain", "kcheck", "lats-noid", "lats", "tls"]
raw = {m: {"total": [], "hs": [], "cpu": []} for m in modes}; trial_rows = []
rng = random.Random(7)
for t in range(TRIALS):
    order = modes[:]; rng.shuffle(order)
    for m in order:
        b = bench(m, N)
        raw[m]["total"] += b["total"]; raw[m]["hs"] += b["hs"]; raw[m]["cpu"].append(b["client_cpu_us"])
        trial_rows.append({"machine": LABEL, "mode": m, "trial": t, "median_total_us": round(float(np.median(b["total"])), 1),
                           "median_handshake_us": round(float(np.median(b["hs"])), 1), "client_cpu_us_per_conn": round(b["client_cpu_us"], 1)})
    print("trial", t, "done", flush=True)
def boot(x, B=2000, seed=11):
    g = np.random.default_rng(seed); x = np.asarray(x)
    meds = np.median(g.choice(x, size=(B, len(x)), replace=True), axis=1); return np.percentile(meds, [2.5, 97.5])
summ = []
for m in modes:
    tot, hs = np.asarray(raw[m]["total"]), np.asarray(raw[m]["hs"])
    lo, hi = boot(tot); hlo, hhi = boot(hs)
    tm = [r["median_total_us"] for r in trial_rows if r["mode"] == m]
    summ.append({"machine": LABEL, "mode": m, "n": len(tot), "median_us": round(float(np.median(tot)), 1), "ci95_lo": round(float(lo), 1),
                 "ci95_hi": round(float(hi), 1), "p95_us": round(float(np.percentile(tot, 95)), 1), "p99_us": round(float(np.percentile(tot, 99)), 1),
                 "trial_median_min": min(tm), "trial_median_max": max(tm),
                 "handshake_median_us": round(float(np.median(hs)), 1), "handshake_ci95_lo": round(float(hlo), 1), "handshake_ci95_hi": round(float(hhi), 1),
                 "client_cpu_us_per_conn": round(float(np.mean(raw[m]["cpu"])), 1)})
for fn, rows in ((f"latency_trials_{LABEL}.csv", trial_rows), (f"latency_summary_{LABEL}.csv", summ)):
    with open(os.path.join(OUT, fn), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
os.makedirs(os.path.join(OUT, "raw"), exist_ok=True)
np.savez_compressed(os.path.join(OUT, "raw", f"latency_raw_{LABEL}.npz"), **{f"{m}_{k}": np.asarray(raw[m][k]) for m in modes for k in ("total", "hs")})

# ------------------------------------------------------------------------------- profile
pp = start([R["server"], "serve", sock("lats_prof"), "lats", "default"], env={"LATS_PROFILE": "1"})
TARGET["lats-prof"] = sock("lats_prof")
args = [PY, R["bench"], "bench", "lats", sock("lats_prof"), str(N)]
e = dict(os.environ); e["LATS_PROFILE"] = "1"; e["LATS_WARM"] = "50"
cb = json.loads(subprocess.run(args, cwd=D, env=e, capture_output=True, text=True, timeout=900).stdout)
time.sleep(0.5)
srv_lines = [json.loads(l) for l in open(sock("lats_prof") + ".prof")][-N:]
prow = []
def agg(side, lists):
    names = [n for n, _ in lists[0]]
    for i, nmx in enumerate(names):
        v = np.asarray([l[i][1] for l in lists if len(l) > i]) / 1000.0
        prow.append({"machine": LABEL, "side": side, "phase": nmx, "mean_us": round(float(v.mean()), 1), "median_us": round(float(np.median(v)), 1)})
agg("client", cb["prof"]); agg("server", srv_lines)
with open(os.path.join(OUT, f"profile_{LABEL}.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(prow[0].keys())); w.writeheader(); w.writerows(prow)

# ------------------------------------------------------------------------------- concurrency
def srv_ticks(p):
    s = open(f"/proc/{p.pid}/stat").read(); r = s[s.rfind(")") + 2:].split(); return int(r[11]) + int(r[12])
SRVP = {"plain": None, "lats": None, "tls": tls_p}
conc_servers = {"plain": start([R["server"], "serve", sock("c_plain"), "plain", "default"]),
                "lats": start([R["server"], "serve", sock("c_lats"), "lats", "default"]), "tls": tls_p}
TARGET["c_plain"], TARGET["c_lats"] = sock("c_plain"), sock("c_lats")
crow = []; per = max(50, N // 5); tck = os.sysconf("SC_CLK_TCK")
for m in ("plain", "lats", "tls"):
    tgt = TARGET["c_" + m] if m != "tls" else TARGET["tls"]
    for K in (1, 2, 4, 8):
        e = dict(os.environ); e["LATS_WARM"] = "0"
        a0 = srv_ticks(conc_servers[m]); t0 = time.perf_counter()
        ps = [subprocess.Popen([PY, R["bench"], "bench", m, tgt, str(per)] + ([CERT] if m == "tls" else []), cwd=D, env=e,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(K)]
        outs = [p.communicate(timeout=1800) for p in ps]; t1 = time.perf_counter(); a1 = srv_ticks(conc_servers[m])
        lats = np.concatenate([json.loads(o[0])["total"] for o in outs])
        crow.append({"machine": LABEL, "mode": m, "clients": K, "connections": K * per, "seconds": round(t1 - t0, 3),
                     "connections_per_s": round(K * per / (t1 - t0), 1), "median_latency_us": round(float(np.median(lats)), 1),
                     "server_cpu_us_per_conn": round((a1 - a0) / tck * 1e6 / (K * per), 1)})
with open(os.path.join(OUT, f"concurrency_{LABEL}.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(crow[0].keys())); w.writeheader(); w.writerows(crow)

# ------------------------------------------------------------------------------- long sessions
srow = []
for m, path in (("plain", sock("plain")), ("lats, no per-message re-check", sock("lats")), ("lats, re-check every message", sock("lats_recheck"))):
    out = subprocess.run([PY, R["bench"], "session", "plain" if m == "plain" else "lats", path, "2000"], cwd=D, capture_output=True, text=True, timeout=600)
    v = np.asarray(json.loads(out.stdout))
    srow.append({"machine": LABEL, "mode": m, "messages": len(v), "median_us": round(float(np.median(v)), 1), "p95_us": round(float(np.percentile(v, 95)), 1)})
with open(os.path.join(OUT, f"session_{LABEL}.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(srow[0].keys())); w.writeheader(); w.writerows(srow)

# ------------------------------------------------------------------------------- components (in-process)
sys.path.insert(0, D); import lats_v1 as L
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
def tmean(fn, n=2000):
    for _ in range(50): fn()
    t0 = time.perf_counter_ns()
    for _ in range(n): fn()
    return (time.perf_counter_ns() - t0) / n / 1000.0
comp = []
a, b = socket.socketpair(); comp.append(("Observe peer: own process (socketpair), depth 2, digests cached", tmean(lambda: L.observe_peer(a))))
o = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); o.connect(sock("plain"))
comp.append(("Observe peer: separate process, depth 2, digests cached", tmean(lambda: L.observe_peer(o))))
for d in range(5): comp.append((f"Identity record of own process, depth {d}, digests cached", tmean(lambda: L.proc_record(os.getpid(), d))))
def cold():
    L._HCACHE.clear(); L.proc_record(os.getpid(), 0)
comp.append(("Identity record, hashing interpreter from cold", tmean(cold, 30)))
x1, x2 = X25519PrivateKey.generate(), X25519PrivateKey.generate()
comp.append(("X25519 key generation + exchange", tmean(lambda: X25519PrivateKey.generate().exchange(x2.public_key()))))
comp.append(("ML-KEM-768 key generation", tmean(lambda: MLKEM768PrivateKey.generate())))
kk = MLKEM768PrivateKey.generate(); pk = kk.public_key(); ss, ct = pk.encapsulate()
comp.append(("ML-KEM-768 encapsulation", tmean(lambda: pk.encapsulate())))
comp.append(("ML-KEM-768 decapsulation", tmean(lambda: kk.decapsulate(ct))))
prk = L._extract(b"x" * 64)
comp.append(("Key schedule (extract + 4 expands + 2 HMACs)", tmean(lambda: ([L._expand(prk, l, b"t" * 32) for l in (b"a", b"b", b"c", b"d")], L.hmac.new(b"k", b"m", "sha256").digest(), L.hmac.new(b"k", b"m", "sha256").digest()))))
rec = L.self_record()
comp.append(("Canonical JSON encode of one identity record", tmean(lambda: L.canon(rec))))
with open(os.path.join(OUT, f"components_{LABEL}.csv"), "w", newline="") as f:
    w = csv.writer(f); w.writerow(["component", "mean_us", "machine"])
    for k, v in comp: w.writerow([k, round(v, 1), LABEL])

# ------------------------------------------------------------------------------- environment and sizes
s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s2.connect(sock("lats")); _ch = L.client_channel(s2, L.client_handshake(s2)["keys"]); _ch.send(b"x" * 64); _ch.recv(); s2.close()
import cryptography
def rd(p):
    try: return open(p).read().strip()
    except Exception: return "n/a"
env = {"machine": LABEL, "platform": platform.platform(), "cpu": platform.machine(), "cpus": os.cpu_count(), "python": platform.python_version(),
       "cryptography": cryptography.__version__, "kernel": platform.release(), "ptrace_scope": rd("/proc/sys/kernel/yama/ptrace_scope"),
       "harness_is_root": os.geteuid() == 0, "interpreter_binary_mb": round(os.path.getsize(os.path.realpath(PY)) / 1e6, 1),
       "message_bytes": dict(L.LAST_SIZES), "trials": TRIALS, "per_trial": N}
json.dump(env, open(os.path.join(OUT, f"env_{LABEL}.json"), "w"), indent=1)

for p in procs:
    try: p.kill()
    except Exception: pass
shutil.rmtree(D, ignore_errors=True)
try: os.unlink(PAYLOAD)
except OSError: pass
print("suite complete", flush=True)
