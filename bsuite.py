#!/usr/bin/env python3
"""Run the strongest single-kernel baseline B* (baseline_kx.py) through the scenarios on which
LATS v1 was claimed to differ. Usage: bsuite.py LABEL OUTDIR"""
import os, sys, json, time, random, shutil, subprocess, tempfile, csv
HERE = os.path.dirname(os.path.abspath(__file__))
LABEL, OUT = sys.argv[1], os.path.abspath(sys.argv[2]); os.makedirs(OUT, exist_ok=True)
D = tempfile.mkdtemp(prefix="lats_b_", dir="/tmp"); os.chmod(D, 0o755)
OUTD = os.path.join(D, "out"); os.makedirs(OUTD); os.chmod(OUTD, 0o777)
PY = sys.executable
for f in ("lats_v1.py", "baseline_kx.py"): shutil.copy(os.path.join(HERE, f), D)
LB = "# B* role launcher: {r}\nimport os, sys\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\nimport baseline_kx, runpy\nrunpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'baseline_kx.py'), run_name='__main__')\n"
LL = "# LATS role launcher: other\nimport os, sys\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\nimport lats_v1\nlats_v1.main()\n"
for r in ("bclient", "bserver", "brelay", "bproxy", "bimpostor"):
    open(os.path.join(D, f"role_{r}.py"), "w").write(LB.format(r=r))
open(os.path.join(D, "role_other.py"), "w").write(LL)
R = {r: os.path.join(D, f"role_{r}.py") for r in ("bclient", "bserver", "brelay", "bproxy", "bimpostor")}
procs = []
def start(args):
    p = subprocess.Popen([PY] + args, cwd=D, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True); procs.append(p)
    l = p.stdout.readline(); assert l.strip() == "ready", (args, l, p.stderr.read() if p.poll() is not None else "")
sock = lambda n: os.path.join(D, n + ".sock")
start([R["bserver"], "serve", sock("srv_pin"), "allow:" + R["bclient"]])
start([R["bserver"], "serve", sock("srv_open"), "default"])
start([R["bimpostor"], "serve", sock("imp"), "default"])
start([R["brelay"], "relay", sock("fw_pin"), sock("srv_pin")])
start([R["brelay"], "relay", sock("fw_open"), sock("srv_open")])
start([R["brelay"], "relay", sock("chain_open"), sock("fw_open")])
start([R["bproxy"], "proxy", sock("px_pin"), sock("srv_pin")])
start([R["bproxy"], "proxy", sock("px_open"), sock("srv_open")])
def run(path, pin, kind="normal", srv=None):
    out = os.path.join(OUTD, f"r{random.randrange(1<<30)}.json")
    n0 = sum(1 for _ in open(sock(srv) + ".log")) if srv and os.path.exists(sock(srv) + ".log") else 0
    subprocess.run([PY, R["bclient"], "client", path, pin, out, kind], cwd=D, timeout=30, capture_output=True)
    time.sleep(0.3)
    res = json.load(open(out)) if os.path.exists(out) else {"result": "error", "reason": "no result", "server_seen": "", "key": ""}
    if srv:
        lines = [json.loads(l) for l in open(sock(srv) + ".log")][n0:]
        keyed = [l for l in lines if "key" in l]; ends = [l for l in lines if "end" in l]
        res["server_peer"] = keyed[-1]["peer"] if keyed else ""
        res["server_key"] = keyed[-1]["key"] if keyed else ""
        res["server_end"] = ends[-1]["end"] if ends else ""
    return res
PIN = R["bserver"]
rows = []
def row(i, scen, cfg, lats, r):
    same = (r.get("key") and r.get("key") == r.get("server_key"))
    rows.append({"id": i, "scenario": scen, "config": cfg, "lats_v1_result": lats, "bstar_result": r["result"],
                 "client_told_peer": r.get("server_seen", ""), "server_told_peer": r.get("server_peer", ""),
                 "same_key_both_ends": "yes" if same else ("no" if r.get("server_key") else ""),
                 "detail": r.get("reason") or r.get("server_end", "")})
row("B1", "Direct", "pins both sides", "accept", run(sock("srv_pin"), PIN, srv="srv_pin"))
row("B2", "Forwarding relay", "pins both sides", "refuse", run(sock("fw_pin"), PIN, srv="srv_pin"))
row("B3", "Honest proxy", "pins both sides", "refuse", run(sock("px_pin"), PIN, srv="srv_pin"))
row("B4", "Impostor server", "client pin", "refuse", run(sock("imp"), PIN))
row("B5", "Client execs mid-handshake, hands keys over", "pins + end re-check", "refuse", run(sock("srv_pin"), PIN, "exec-during", srv="srv_pin"))
row("B6", "Client execs after handshake (keys lost)", "pins", "refuse", run(sock("srv_pin"), PIN, "exec-after", srv="srv_pin"))
row("B7", "Client execs after handshake, hands keys over", "pins, no per-message re-check", "accept", run(sock("srv_pin"), PIN, "exec-after-keys", srv="srv_pin"))
row("B8", "Checked client passes its socket to another process", "pins, no per-message re-check", "refuse", run(sock("srv_pin"), PIN, "handoff", srv="srv_pin"))
row("B9", "Forwarding relay", "no pins (same-user policy)", "refuse", run(sock("fw_open"), "", srv="srv_open"))
row("B10", "Two forwarding relays in a chain", "no pins (same-user policy)", "refuse", run(sock("chain_open"), "", srv="srv_open"))
row("B11", "Honest proxy", "no pins (same-user policy)", "accept [relay]", run(sock("px_open"), "", srv="srv_open"))
row("B12", "Impostor server", "no pins", "accept [impostor]", run(sock("imp"), ""))
with open(os.path.join(OUT, f"bstar_{LABEL}.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
for p in procs: p.kill()
shutil.rmtree(D, ignore_errors=True)
for r in rows: print(r)
