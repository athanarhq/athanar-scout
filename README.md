# Athanar Scout (lite)

**Measure your post-quantum exposure in one command.** Scout probes what your
TLS endpoints *actually negotiate* — not what your documents claim — and emits a
standards-shaped **CBOM (CycloneDX 1.6)** you can hand to an auditor, a prime, or
your own migration team.

Built for the deadlines that are already law: EO 14412 and OMB M-26-15 (agency
migration plans, automated inventories feeding a central CBOM), CNSA 2.0 from
Jan 1, 2027, key establishment migrated by Dec 31, 2030, signatures by
Dec 31, 2031.

## What it does

- Negotiated-handshake probing (Sensor 1): hybrid groups per RFC 10024
  (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), pure ML-KEM, or
  classical — measured, never inferred. Dead/filtered/non-TLS targets are
  reported as **no-TLS-response**, never mislabeled "classical."
- Full certificate facts + findings: classical signature under a hybrid
  handshake (the HNDL gap), expired/expiring certificates, obsolete TLS.
- CBOM emission mapped per the M-26-15 → CycloneDX 1.6 reference crosswalk
  (`docs/CBOM-CROSSWALK.md`), valid against the official schema.
- **31-questions evidence pass** (v0.2.0): every scan also grades the 31
  questions from the ASD ACSC / CISA / NSA "Post-quantum questions to ask
  your vendors" against the measurement — *answered from measurement*,
  *partial* (with the missing part named), or *requires a human answer*.
  No overclaiming: most of the 31 are vendor-process questions a TLS probe
  cannot answer, and the pass says so, question by question, with the
  probe/CBOM evidence cited field + value wherever measurement speaks.
- Batch + parallel scanning for estate inventories (`--targets-file`, `--jobs`).

## Quick start

```bash
# requires: Python 3.10+, OpenSSL ≥ 3.5 on PATH for hybrid-group detection
# (older OpenSSL still works — hybrid groups simply won't be offered)
python3 scout.py example.com:443 --out ./out
python3 scout.py --targets-file targets.txt --jobs 8 --out ./out
```

Each target produces one `<host>_<port>.cbom.json` plus a printed classification
and findings list, and (v0.2.0) a `<host>_<port>.evidence.json` /
`.evidence.txt` pair grading the 31 vendor questions against the scan.
`sensor1_probe.py` is the single-target diagnostic version
with a full JSON evidence record. Saved probe records can be graded after
the fact with `python3 evidence_pass.py probe-result.json`.

## Telemetry: none

Scout sends nothing anywhere. No phone-home, no analytics, no account. It is
built for restricted environments; your inventory never leaves your building.
(That is the point.)

## Scout lite vs. the full platform

Scout is the free sensor. The commercial platform adds configuration/SBOM
analysis, the prioritization brain, signed CBOM delivery, drift monitoring,
M-26-15-shaped assessment reports, and the remediation pilot — see
**Athanar — Quantum Readiness** for assessments and monitoring.

## License

Apache License 2.0 (see `LICENSE`). Detection logic is original; OpenSSL is
invoked as an external tool.
