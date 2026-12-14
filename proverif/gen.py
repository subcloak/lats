"""Generate the ProVerif models of the LATS v1 handshake and its variants.

Model of the kernel: each connection is a pair of private channels (one per direction) plus a
kernel table entry conns(up, down, connector, acceptor). Only the two endpoints hold the channels,
so bytes on a socket cannot be injected by a third party; a copy of every message is also sent on
the public channel c, so the attacker reads all handshake traffic. The attacker owns identity idE:
it can connect to any acceptor as idE, and honest clients may be steered to connect to idE
(a relay or an impostor bound to the socket path). Observation (SO_PEERPIDFD + /proc) is a table
lookup: what the kernel recorded for the other end of this connection.
"""
import sys, os

VARIANTS = {
    "full":       dict(s_obs=True,  s_cf=True,  c_obs=True,  c_sh=True,  keys="h3", fin="transcript"),
    "noexchange": dict(s_obs=True,  s_cf=False, c_obs=True,  c_sh=False, keys="h3", fin="transcript"),
    "v0keys":     dict(s_obs=True,  s_cf=True,  c_obs=True,  c_sh=True,  keys="h1", fin="transcript"),
    "nobind":     dict(s_obs=True,  s_cf=True,  c_obs=True,  c_sh=True,  keys="kx", fin="kx"),
    "noid":       dict(s_obs=False, s_cf=False, c_obs=False, c_sh=False, keys="h3", fin="transcript"),
}

HEAD = r"""
free c: channel.
type ident.
type skey.
type pkey.
type G.
type exponent.

free idC, idS, idE: ident.
const grantRead: bitstring.
const lsf, lcf, lc2s: bitstring.

const g: G [data].
fun exp(G, exponent): G.
equation forall x: exponent, y: exponent; exp(exp(g, x), y) = exp(exp(g, y), x).

fun kpk(skey): pkey.
fun kenc(pkey, bitstring): bitstring.
reduc forall sk: skey, k: bitstring; kdec(sk, kenc(kpk(sk), k)) = k.

fun ext(G, bitstring): bitstring.
fun kdf(bitstring, bitstring, bitstring): bitstring.
fun mac(bitstring, bitstring): bitstring.
fun hash(bitstring): bitstring.
fun senc(bitstring, bitstring): bitstring.
reduc forall k: bitstring, m: bitstring; sdec(k, senc(k, m)) = m.

table conns(channel, channel, ident, ident).

event ClientCommit(ident, ident, bitstring).
event ClientAccept(ident, ident, bitstring, bitstring).
event ServerSentSH(ident, ident, bitstring).
event ServerAccept(ident, ident, bitstring).

free secC, secS: bitstring [private].

(* Q1, Q2: secrecy of session keys between honest parties, from each side *)
query attacker(secC).
query attacker(secS).
(* Q3: a server that accepts the honest client idC was talking to idC, which derived the same key and believes it talks to idS *)
query k: bitstring; inj-event(ServerAccept(idC, idS, k)) ==> inj-event(ClientCommit(idC, idS, k)).
(* Q4: a client that accepts the honest server idS saw the same ServerHello idS sent, with idS having observed idC *)
query h: bitstring, k: bitstring; inj-event(ClientAccept(idC, idS, h, k)) ==> inj-event(ServerSentSH(idC, idS, h)).
(* Q5: no unknown key share: if server idS and client idC end with the same key, each names the other *)
query x: ident, y: ident, k: bitstring; event(ServerAccept(x, idS, k)) && event(ClientCommit(idC, y, k)) ==> x = idC && y = idS.
(* Q6, Q7: sanity, the honest run is reachable (expected result: false) *)
query h: bitstring, k: bitstring; event(ClientAccept(idC, idS, h, k)).
query k: bitstring; event(ServerAccept(idC, idS, k)).
"""


def gen(v):
    o = VARIANTS[v]
    if o["fin"] == "transcript":
        c_h1 = "let h1 = hash((CH, SHb)) in"
        s_h1 = "let h1 = hash((CH, SHb)) in"
        h2 = "let h2 = hash((CH, SHb, finS, cfb)) in"
    else:  # nobind: Finished and keys cover only the key shares
        c_h1 = "let h1 = hash((gx, gy)) in"
        s_h1 = "let h1 = hash((gx, gy)) in"
        h2 = "let h2 = h1 in"
    keyb = {"h3": "hash((h2, finC))", "h1": "h1", "kx": "h1"}[o["keys"]]
    client = f"""
let Client(me: ident) =
  in(c, a: ident);
  new up: channel; new dn: channel;
  insert conns(up, dn, me, a);
  (if a = idE then out(c, (up, dn))) | (
  new x: exponent; new sk: skey; new nC: bitstring;
  let gx = exp(g, x) in
  let CH = (nC, me, gx, kpk(sk)) in
  out(up, CH); out(c, CH);
  in(dn, (nS: bitstring, selfS: ident, obsC: ident, grant: bitstring, gy: G, ct: bitstring, finS: bitstring));
  let SHb = (nS, selfS, obsC, grant, gy, ct) in
  let prk = ext(exp(gy, x), kdec(sk, ct)) in
  {c_h1}
  if finS = mac(kdf(prk, lsf, h1), h1) then
  let obsS = {"a" if o["c_obs"] else "selfS"} in
  {"if obsS = selfS then" if o["c_obs"] else ""}
  {"if obsC = me then" if o["c_sh"] else ""}
  let cfb = obsS in
  {h2}
  let finC = mac(kdf(prk, lcf, h1), h2) in
  let k = kdf(prk, lc2s, {keyb}) in
  event ClientCommit(me, obsS, k);
  out(up, (cfb, finC)); out(c, (cfb, finC));
  event ClientAccept(me, obsS, h1, k);
  if obsS = idS then out(c, senc(k, secC))).
"""
    server = f"""
let Server(me: ident) =
  get conns(up, dn, conn_peer, =me) in
  in(up, CH: bitstring);
  let (nC: bitstring, selfC: ident, gx: G, pkC: pkey) = CH in
  let peer = {"conn_peer" if o["s_obs"] else "selfC"} in
  {"if peer = selfC then" if o["s_obs"] else ""}
  new y: exponent; new kss: bitstring; new nS: bitstring;
  let gy = exp(g, y) in
  let ct = kenc(pkC, kss) in
  let prk = ext(exp(gx, y), kss) in
  let SHb = (nS, me, peer, grantRead, gy, ct) in
  {s_h1}
  let finS = mac(kdf(prk, lsf, h1), h1) in
  event ServerSentSH(peer, me, h1);
  out(dn, (nS, me, peer, grantRead, gy, ct, finS)); out(c, (nS, me, peer, grantRead, gy, ct, finS));
  in(up, (cfb: ident, finC: bitstring));
  {"if cfb = me then" if o["s_cf"] else ""}
  {h2}
  if finC = mac(kdf(prk, lcf, h1), h2) then
  let k = kdf(prk, lc2s, {keyb}) in
  event ServerAccept(peer, me, k);
  if peer = idC then out(c, senc(k, secS)).
"""
    attacker = """
let AttackerConnects =
  in(c, a: ident);
  new up: channel; new dn: channel;
  insert conns(up, dn, idE, a);
  out(c, (up, dn)).

process
  (!Client(idC)) | (!Server(idS)) | (!AttackerConnects)
"""
    return f"(* LATS v1 handshake, variant: {v} *)\n" + HEAD + client + server + attacker


def bstar(pinned):
    """Baseline B*: kernel observation and optional pins on each side, anonymous transcript-bound key exchange."""
    cpin = "if a = idS then" if pinned else ""
    spin = "if conn_peer = idC then" if pinned else ""
    client = f"""
let Client(me: ident) =
  in(c, a: ident);
  new up: channel; new dn: channel;
  insert conns(up, dn, me, a);
  (if a = idE then out(c, (up, dn))) | (
  {cpin}
  new x: exponent; new sk: skey; new nC: bitstring;
  let gx = exp(g, x) in
  let CH = (nC, gx, kpk(sk)) in
  out(up, CH); out(c, CH);
  in(dn, (nS: bitstring, gy: G, ct: bitstring, finS: bitstring));
  let SHb = (nS, gy, ct) in
  let prk = ext(exp(gy, x), kdec(sk, ct)) in
  let h1 = hash((CH, SHb)) in
  if finS = mac(kdf(prk, lsf, h1), h1) then
  let obsS = a in
  let h2 = hash((CH, SHb, finS)) in
  let finC = mac(kdf(prk, lcf, h1), h2) in
  let k = kdf(prk, lc2s, hash((h2, finC))) in
  event ClientCommit(me, obsS, k);
  out(up, finC); out(c, finC);
  event ClientAccept(me, obsS, h1, k);
  if obsS = idS then out(c, senc(k, secC))).
"""
    server = f"""
let Server(me: ident) =
  get conns(up, dn, conn_peer, =me) in
  {spin}
  in(up, CH: bitstring);
  let (nC: bitstring, gx: G, pkC: pkey) = CH in
  let peer = conn_peer in
  new y: exponent; new kss: bitstring; new nS: bitstring;
  let gy = exp(g, y) in
  let ct = kenc(pkC, kss) in
  let prk = ext(exp(gx, y), kss) in
  let SHb = (nS, gy, ct) in
  let h1 = hash((CH, SHb)) in
  let finS = mac(kdf(prk, lsf, h1), h1) in
  event ServerSentSH(peer, me, h1);
  out(dn, (nS, gy, ct, finS)); out(c, (nS, gy, ct, finS));
  in(up, finC: bitstring);
  let h2 = hash((CH, SHb, finS)) in
  if finC = mac(kdf(prk, lcf, h1), h2) then
  let k = kdf(prk, lc2s, hash((h2, finC))) in
  event ServerAccept(peer, me, k);
  if peer = idC then out(c, senc(k, secS)).
"""
    att = """
let AttackerConnects =
  in(c, a: ident);
  new up: channel; new dn: channel;
  insert conns(up, dn, idE, a);
  out(c, (up, dn)).

process
  (!Client(idC)) | (!Server(idS)) | (!AttackerConnects)
"""
    return f"(* Baseline B*: mutual kernel checks + anonymous transcript-bound key exchange, pinned={pinned} *)\n" + HEAD + client + server + att


def lats_pinned():
    src = gen("full")
    return (src.replace("  let obsS = a in", "  let obsS = a in\n  if a = idS then")
               .replace("  let peer = conn_peer in", "  let peer = conn_peer in\n  if conn_peer = idC then"))


if __name__ == "__main__":
    outdir = sys.argv[1]
    os.makedirs(outdir, exist_ok=True)
    for v in VARIANTS:
        open(os.path.join(outdir, f"lats_{v}.pv"), "w").write(gen(v))
    open(os.path.join(outdir, "lats_full_pinned.pv"), "w").write(lats_pinned())
    open(os.path.join(outdir, "bstar_open.pv"), "w").write(bstar(False))
    open(os.path.join(outdir, "bstar_pinned.pv"), "w").write(bstar(True))
    print("wrote", list(VARIANTS) + ["full_pinned", "bstar_open", "bstar_pinned"])
