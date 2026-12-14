# LATS: mutually attested transport for same-host communication

Code, formal models and measurements for Subcloak Research report **SR-2026-01**:

> Monish Basaniwal. *LATS: Mutually Attested Transport for Same-Host Communication, and What It Adds over Kernel Peer Checks.* Subcloak technical report SR-2026-01, version 1.0, 15 December 2026.
> https://research.subcloak.com/lats/

LATS is a handshake in which each endpoint compares its kernel's observation of the peer process (`SO_PEERPIDFD` plus `/proc`) with the peer's self-description. It binds both identity records, the transcript and a hybrid X25519 + ML-KEM-768 exchange into the session keys. The report verifies it in ProVerif and then compares it with **B\***, the strongest simple design: mutual kernel checks with allowlists, followed by an ordinary transcript-bound key exchange.

**Result in one line:** on one kernel, once both sides pin their peer, B\* matches LATS in all 12 differential scenarios and satisfies the same ProVerif properties. LATS differs only without pins (it prevents an unknown-key-share through a forwarding relay). The report turns this into seven rules for builders.

## Contents

| Path | What it is |
|---|---|
| `lats_v1.py` | LATS v1 prototype: handshake, Linux identity backend, policies, ChaCha20-Poly1305 record layer, relays, benchmark roles |
| `baseline_kx.py` | The B\* baseline, reusing the same backend, key schedule and record layer |
| `suite.py` | 33 attack scenarios, kernel-check matrix, latency, per-phase profile, concurrency, long sessions, component costs |
| `bsuite.py` | The 12 differential scenarios B1 to B12, LATS against B\* |
| `proverif/gen.py` | Generates the eight ProVerif models |
| `proverif/models/` | The models (`.pv`) and ProVerif 2.05 output (`.out`) |
| `results/` | Every CSV and JSON behind the report's tables, for both machines |
| `paper/` | The report as PDF and LaTeX source |

`results/raw/` has per-connection latencies for the x86 machine only; the ARM64 summaries in `results/` were computed on that machine.

## Requirements

- Linux 6.5 or later (`SO_PEERPIDFD`). Tested on 6.18 (x86-64) and 6.8 (aarch64).
- Python 3.10 or later with `cryptography` (ML-KEM support; tested with 50.0.1 and 50.0.2) and `numpy`.
- ProVerif 2.05 for the models.

```sh
pip install cryptography numpy
```

## Reproduce

```sh
# Attack suite and benchmarks (about a minute on 2 to 4 vCPUs).
# Arguments: machine label, output folder, [trials], [connections per trial].
python3 suite.py my-machine out/ 5 1000

# Differential scenarios, LATS against B*
python3 bsuite.py my-machine out/

# Formal models
python3 proverif/gen.py models/
for f in models/*.pv; do proverif "$f" > "${f%.pv}.out"; done
```

Two scenarios (a client running as a different user, and one in a separate PID namespace) need root. Without it, `suite.py` records them as "not run".

## Status

This is a research prototype written for clarity, not a production library. Only the Linux Unix-socket backend is built. macOS, Windows, loopback TCP, stdio and the cross-VM design are specified in the report but not implemented.

## Licence

Code: Apache License 2.0 (`LICENSE`). Report text in `paper/`: CC BY 4.0.

## Citation

See `CITATION.cff`, or:

```bibtex
@techreport{basaniwal2026lats,
  author      = {Monish Basaniwal},
  title       = {{LATS}: Mutually Attested Transport for Same-Host
                 Communication, and What It Adds over Kernel Peer Checks},
  institution = {Subcloak},
  type        = {Technical report},
  number      = {SR-2026-01},
  year        = {2026},
  month       = dec,
  note        = {Version 1.0},
  url         = {https://research.subcloak.com/lats/}
}
```
