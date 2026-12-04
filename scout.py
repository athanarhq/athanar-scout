#!/usr/bin/env python3
"""
Athanar Scout — core build (v0.2.0, Athanar, 2026-10-14).

The free lite scanner's engine, per OPEN-SOURCE-STRATEGY.md: point it at TLS
endpoints; it reports the actually-negotiated key exchange (classical-only vs
hybrid post-quantum, IETF RFC 10024), extracts certificate facts, classifies
findings in plain language, and emits a standards-based CBOM (CycloneDX 1.6)
per target, authored exactly per CBOM-CROSSWALK.md (schema-corrected rules).

Design discipline (from OSS-COMPONENT-AUDIT.md): openssl is invoked as an
EXTERNAL subprocess and its output parsed — nothing is linked. Works with any
openssl that has the hybrid groups: OpenSSL >= 3.5 natively, or 3.x with the
OQS provider loaded via OPENSSL_CONF.

Usage:
  python3 scout.py cloudflare.com example.com:8443 [--openssl /path/openssl] [--out DIR]
  python3 scout.py --targets targets.txt
"""
import argparse, ipaddress, json, os, re, subprocess, sys, uuid
from datetime import datetime, timezone

import evidence_pass

HYBRID_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]  # RFC 10024
PQ_GROUPS = HYBRID_GROUPS + ["MLKEM512", "MLKEM768", "MLKEM1024"]

# Group knowledge table. Quantum levels follow CBOM-CROSSWALK.md §3 where present.
# Rule (crosswalk §2): never fabricate a level for an unclassifiable algorithm —
# unknown groups are emitted with minimal properties plus a finding instead.
GROUP_TABLE = {
    "X25519MLKEM768": [("ML-KEM-768", "kem", "2.16.840.1.101.3.4.4.2", "768", 192, 3),
                       ("X25519", "key-agree", None, None, 128, 0)],
    "SecP256r1MLKEM768": [("ML-KEM-768", "kem", "2.16.840.1.101.3.4.4.2", "768", 192, 3),
                          ("ECDH P-256", "key-agree", None, None, 128, 0)],
    "SecP384r1MLKEM1024": [("ML-KEM-1024", "kem", "2.16.840.1.101.3.4.4.3", "1024", 256, 5),
                           ("ECDH P-384", "key-agree", None, None, 192, 0)],
    "MLKEM512": [("ML-KEM-512", "kem", "2.16.840.1.101.3.4.4.1", "512", 128, 1)],
    "MLKEM768": [("ML-KEM-768", "kem", "2.16.840.1.101.3.4.4.2", "768", 192, 3)],
    "MLKEM1024": [("ML-KEM-1024", "kem", "2.16.840.1.101.3.4.4.3", "1024", 256, 5)],
    "X25519": [("X25519", "key-agree", None, None, 128, 0)],
    "ECDH": [("ECDH (curve not reported)", "key-agree", None, None, None, 0)],
    "X448": [("X448", "key-agree", None, None, 224, 0)],
    "secp256r1": [("ECDH P-256", "key-agree", None, None, 128, 0)],
    "secp384r1": [("ECDH P-384", "key-agree", None, None, 192, 0)],
    "secp521r1": [("ECDH P-521", "key-agree", None, None, 256, 0)],
    "ffdhe2048": [("FFDHE-2048", "key-agree", None, "2048", 112, 0)],
    "ffdhe3072": [("FFDHE-3072", "key-agree", None, "3072", 128, 0)],
    "ffdhe4096": [("FFDHE-4096", "key-agree", None, "4096", 128, 0)],
}
SUITE_TABLE = {  # TLS 1.3 suites: name -> (AEAD asset, hash asset)
    "TLS_AES_256_GCM_SHA384": (("AES-256-GCM", "2.16.840.1.101.3.4.1.46", "256", 256, 5),
                               ("SHA-384", "2.16.840.1.101.3.4.2.9", 4)),
    "TLS_AES_128_GCM_SHA256": (("AES-128-GCM", "2.16.840.1.101.3.4.1.26", "128", 128, 1),
                               ("SHA-256", "2.16.840.1.101.3.4.2.8", 2)),
    "TLS_CHACHA20_POLY1305_SHA256": (("ChaCha20-Poly1305", None, None, 256, 5),
                                     ("SHA-256", "2.16.840.1.101.3.4.2.8", 2)),
}


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def split_target(t):
    """Parse host / host:port / [ipv6] / [ipv6]:port. Bare IPv6 must be bracketed."""
    t = t.strip()
    if t.startswith("["):
        m = re.match(r"\[([^\]]+)\](?::(\d+))?$", t)
        if not m:
            raise ValueError(f"Malformed bracketed target: {t!r}")
        return m.group(1), int(m.group(2)) if m.group(2) else 443
    if t.count(":") == 1:
        h, p = t.split(":")
        return h, int(p)
    if ":" not in t:
        return t, 443
    raise ValueError(f"Target {t!r}: bare IPv6 addresses must be bracketed, e.g. [::1]:443")


def connect_str(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def run_s_client(openssl, host, port, groups=None):
    cmd = [openssl, "s_client", "-connect", connect_str(host, port), "-brief"]
    if not _is_ip(host):
        cmd += ["-servername", host]  # SNI is a name; sending an IP literal breaks some servers
    if groups:
        cmd += ["-groups", ":".join(groups)]
    try:
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=15)
        out = p.stdout + p.stderr
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"") + (e.stderr or b"")
    return out.decode("utf-8", "replace")


def parse_brief(out):
    r = {}
    m = re.search(r"Protocol(?: version)?\s*:\s*(\S+)", out)
    r["tls_version"] = m.group(1).replace("TLSv", "TLS ") if m else None
    m = re.search(r"Ciphersuite\s*:\s*(\S+)", out)
    r["cipher_suite"] = m.group(1) if m else None
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
    if m:
        r["negotiated_group"] = {"prime256v1": "secp256r1",
                                 "prime384v1": "secp384r1"}.get(m.group(1), m.group(1))
    else:
        # OpenSSL 3.5 prints "Peer Temp Key:"; 3.0-3.2 print "Server Temp Key:".
        # The line carries the curve as a second field ("ECDH, prime256v1, 256 bits");
        # capture it — without it the group degrades to a bare "ECDH".
        m = re.search(r"(?:Peer|Server) Temp Key:\s*([A-Za-z0-9_-]+)(?:,\s*([A-Za-z0-9_-]+))?", out)
        if m and m.group(1) == "ECDH" and m.group(2):
            r["negotiated_group"] = {"prime256v1": "secp256r1", "P-256": "secp256r1",
                                     "prime384v1": "secp384r1", "P-384": "secp384r1",
                                     "secp521r1": "secp521r1", "P-521": "secp521r1"}.get(m.group(2), "ECDH")
        else:
            r["negotiated_group"] = m.group(1) if m else None
    m = re.search(r"Signature type:\s*(.+)", out)
    r["peer_signature"] = m.group(1).strip() if m else None
    return r


def get_cert(openssl, host, port):
    cmd = [openssl, "s_client", "-connect", connect_str(host, port), "-showcerts"]
    if not _is_ip(host):
        cmd += ["-servername", host]
    try:
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=15)
    except subprocess.TimeoutExpired:
        return {}
    text = p.stdout.decode("utf-8", "replace")
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    if not m:
        return {}
    q = subprocess.run([openssl, "x509", "-noout", "-subject", "-issuer", "-dates", "-text"],
                       input=m.group(0).encode(), capture_output=True, timeout=30)
    t = q.stdout.decode("utf-8", "replace")
    cert = {}
    for label, pats in [("subject", [r"(?m)^subject=(.+)$", r"Subject:\s*(.+)"]),
                        ("issuer", [r"(?m)^issuer=(.+)$", r"Issuer:\s*(.+)"]),
                        ("not_before", [r"(?m)^notBefore=(.+)$", r"Not Before:\s*(.+)"]),
                        ("not_after", [r"(?m)^notAfter=(.+)$", r"Not After\s*:\s*(.+)"]),
                        ("signature_algorithm", [r"Signature Algorithm:\s*(\S+)"])]:
        cert[label] = None
        for pat in pats:
            mm = re.search(pat, t)
            if mm:
                cert[label] = mm.group(1).strip()
                break
    mm = re.search(r"Public-Key:\s*\((\d+) bit\)", t)
    cert["public_key_bits"] = int(mm.group(1)) if mm else None
    mm = re.search(r"Public Key Algorithm:\s*(\S+)", t)
    cert["public_key_algorithm"] = mm.group(1) if mm else None
    return cert


def probe(openssl, host, port):
    # The three openssl calls are independent — run them concurrently so one
    # target costs one round-trip of latency, not three (estate-scale speed).
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=3) as ex:
        f_base = ex.submit(run_s_client, openssl, host, port)
        f_forced = ex.submit(run_s_client, openssl, host, port, HYBRID_GROUPS)
        f_cert = ex.submit(get_cert, openssl, host, port)
        base = parse_brief(f_base.result())
        forced = parse_brief(f_forced.result())
        cert = f_cert.result()
    return {"host": host, "port": port, "display": connect_str(host, port),
            "negotiated": base,
            "hybrid_supported": forced.get("negotiated_group") in PQ_GROUPS,
            "certificate": cert}


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


OBSOLETE_TLS = ("TLS 1.0", "TLS 1.1", "SSL 2.0", "SSL 3.0")


def cert_date(s):
    if not s:
        return None
    try:
        return datetime.strptime(" ".join(s.split()), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def cert_expiry_finding(cert):
    exp = cert_date(cert.get("not_after"))
    if not exp:
        return None
    days = (exp - datetime.now(timezone.utc)).days
    when = exp.strftime("%Y-%m-%d")
    if days < 0:
        return f"Certificate EXPIRED on {when} — immediate operational and trust risk."
    if days <= 30:
        return f"Certificate expires within 30 days ({when}) — renewal risk inside the migration window."
    return None


def sig_asset(cert):
    """Map the cert's signature/key facts to an algorithm asset tuple."""
    sig = (cert.get("signature_algorithm") or "").lower()
    bits = cert.get("public_key_bits")
    if "rsae" in sig or "rsassa" in sig or "withrsa" in sig or (cert.get("public_key_algorithm") or "") == "rsaEncryption":
        return (f"RSA-{bits}" if bits else "RSA", "signature", "1.2.840.113549.1.1.1",
                str(bits) if bits else None, 112 if bits and bits < 3072 else 128, 0)
    if "ecdsa" in sig:
        return ("ECDSA", "signature", None, None, 128, 0)
    if "ed25519" in sig:
        return ("Ed25519", "signature", "1.3.101.112", None, 128, 0)
    return None


def build_cbom(res):
    host, port, neg, cert = res["host"], res["port"], res["negotiated"], res["certificate"]
    display = res.get("display") or f"{host}:{port}"
    group = neg.get("negotiated_group")
    comps, findings = [], []

    def alg_asset(ref, name, primitive, oid, param, classical, quantum, funcs):
        ap = {"primitive": primitive, "cryptoFunctions": funcs,
              "nistQuantumSecurityLevel": quantum}
        if classical is not None:
            ap["classicalSecurityLevel"] = classical
        if param:
            ap["parameterSetIdentifier"] = param
        cp = {"assetType": "algorithm", "algorithmProperties": ap}
        if oid:
            cp["oid"] = oid
        return {"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": cp}

    alg_refs, group_algs = [], GROUP_TABLE.get(group, [])
    if group and not group_algs:
        findings.append(f"Unrecognized key-exchange group '{group}' — emitted with minimal properties for analyst review.")
    for (name, prim, oid, param, cl, q) in group_algs:
        ref = f"alg-{slug(name)}"
        alg_refs.append(ref)
        comps.append(alg_asset(ref, name, prim, oid, param, cl, q,
                               ["encapsulate", "decapsulate"] if prim == "kem" else ["keygen"]))

    suite = SUITE_TABLE.get(neg.get("cipher_suite") or "")
    if suite:
        (an, aoid, aparam, acl, aq), (hn, hoid, hq) = suite
        comps.append(alg_asset(f"alg-{slug(an)}", an, "block-cipher", aoid, aparam, acl, aq, ["encrypt", "decrypt"]))
        comps.append(alg_asset(f"alg-{slug(hn)}", hn, "hash", hoid, None, hq * 64, hq, ["digest"]))
        alg_refs += [f"alg-{slug(an)}", f"alg-{slug(hn)}"]

    sa = sig_asset(cert)
    sig_ref = None
    if sa:
        sig_ref = f"alg-{slug(sa[0])}"
        comps.append(alg_asset(sig_ref, sa[0], sa[1], sa[2], sa[3], sa[4], sa[5], ["sign", "verify"]))
        alg_refs.append(sig_ref)
        comps.append({
            "type": "cryptographic-asset", "bom-ref": "key-endpoint-pub", "name": "endpoint public key",
            "cryptoProperties": {"assetType": "related-crypto-material",
                                 "relatedCryptoMaterialProperties": {
                                     "type": "public-key", "id": f"{host}-{port}-pubkey",
                                     "state": "active", "algorithmRef": sig_ref,
                                     "size": cert.get("public_key_bits") or 0,
                                     "format": "x509"}}})
        comps.append({
            "type": "cryptographic-asset", "bom-ref": "cert-endpoint", "name": "endpoint certificate",
            "cryptoProperties": {"assetType": "certificate",
                                 "certificateProperties": {
                                     "subjectName": cert.get("subject") or "",
                                     "issuerName": cert.get("issuer") or "",
                                     "signatureAlgorithmRef": sig_ref,
                                     "subjectPublicKeyRef": "key-endpoint-pub",
                                     "certificateFormat": "x509"}}})

    proto = {"type": "cryptographic-asset", "bom-ref": "proto-tls", "name": f"TLS ({display})",
             "cryptoProperties": {"assetType": "protocol",
                                  "protocolProperties": {
                                      "type": "tls",
                                      "version": (neg.get("tls_version") or "").replace("TLS ", ""),
                                      "cipherSuites": [{"name": f"{neg.get('cipher_suite') or 'unknown'} / group {group or 'unknown'}",
                                                        "algorithms": alg_refs}]}},
             "evidence": {"occurrences": [{"location": display}]}}
    comps.insert(0, proto)

    hybrid = group in HYBRID_GROUPS
    pq_kem = any(prim == "kem" and q >= 1 for (_, prim, _, _, _, q) in group_algs)
    handshake_seen = bool(neg.get("tls_version") or neg.get("cipher_suite") or group)
    if hybrid:
        findings.insert(0, "Hybrid post-quantum key exchange negotiated (RFC 10024) — HNDL-protected in transit.")
        classification = "hybrid-pqc"
    elif pq_kem:
        findings.insert(0, f"Post-quantum key exchange negotiated ({group}) — HNDL-protected in transit.")
        classification = "pqc"
    elif group and group_algs:
        findings.insert(0, f"Classical-only key exchange ({group}) — recorded data is harvest-now-decrypt-later exposed.")
        classification = "classical-only"
    elif group:
        classification = "unknown-group"
    elif handshake_seen:
        findings.insert(0, "TLS responded, but the negotiated key-exchange group could not be determined — analyst review required.")
        classification = "unknown"
    else:
        findings.insert(0, "No TLS handshake completed — target unreachable, filtered, non-TLS, or requires client authentication. Do not treat as a cryptography finding.")
        classification = "no-tls-response"
    if sa and sa[5] == 0:
        findings.append(f"Certificate signature is Shor-vulnerable ({cert.get('signature_algorithm')}) — ML-DSA migration is a roadmap item.")
    if (neg.get("tls_version") or "") in OBSOLETE_TLS:
        findings.append(f"Obsolete TLS version negotiated ({neg.get('tls_version')}) — disable everything below TLS 1.2.")
    ef = cert_expiry_finding(cert)
    if ef:
        findings.append(ef)

    cbom = {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "lifecycles": [{"phase": "discovery"}],
                         "tools": [{"vendor": "Athanar", "name": "athanar-scout", "version": "0.2.0"}],
                         "component": {"type": "application", "bom-ref": "target",
                                       "name": display}},
            "components": comps}
    return cbom, classification, findings


def process_target(openssl, out, t):
    host, port = split_target(t)
    res = probe(openssl, host, port)
    cbom, classification, findings = build_cbom(res)
    fn = os.path.join(out, f"{slug(host)}_{port}.cbom.json")
    with open(fn, "w") as f:
        json.dump(cbom, f, indent=2)
    # 31-questions evidence pass: grade the ACSC/CISA/NSA vendor questions
    # against this measurement (evidence_pass.py — partial means partial,
    # and what measurement cannot answer is marked as requiring a human).
    ep = evidence_pass.build_evidence_pass(res, cbom=cbom, classification=classification)
    efn = os.path.join(out, f"{slug(host)}_{port}.evidence.json")
    with open(efn, "w") as f:
        json.dump(ep, f, indent=2)
    with open(os.path.join(out, f"{slug(host)}_{port}.evidence.txt"), "w") as f:
        f.write(evidence_pass.render_text(ep))
    s = ep["summary"]
    lines = [f"\n== {res['display']} — {classification} — CBOM: {fn}"]
    lines += [f"   • {fd}" for fd in findings]
    lines.append(f"   • 31-questions evidence pass: {s[evidence_pass.ANSWERED]} answered from "
                 f"measurement · {s[evidence_pass.PARTIAL]} partial · "
                 f"{s[evidence_pass.HUMAN]} require a human answer — {efn}")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Athanar Scout core — PQC readiness probe + CBOM")
    ap.add_argument("targets", nargs="*", help="host or host:port")
    ap.add_argument("--targets-file", dest="targets_file", help="file with one target per line")
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--out", default="scout-out")
    ap.add_argument("--jobs", type=int, default=1,
                    help="parallel probes (estate-scale scanning); output stays in input order")
    args = ap.parse_args()
    # Degraded-OpenSSL warning: hybrid-group detection needs OpenSSL >= 3.5.
    # Older OpenSSL still classifies classical handshakes, but hybrid support
    # cannot be confirmed; LibreSSL (macOS stock) cannot run the -brief probe
    # at all and results will read "unknown"/"no-tls-response". Say so loudly
    # rather than letting a degraded run look like a finding.
    try:
        v = subprocess.run([args.openssl, "version"], capture_output=True,
                           timeout=10).stdout.decode("utf-8", "replace").strip()
    except Exception:
        v = ""
    import re as _re
    _m = _re.search(r"OpenSSL (\d+)\.(\d+)", v)
    if v.startswith("LibreSSL") or not _m or (int(_m.group(1)), int(_m.group(2))) < (3, 5):
        print(f"WARNING: '{v or args.openssl}' — hybrid PQC detection requires OpenSSL >= 3.5. "
              "Classical results remain valid; hybrid support will be under-reported. "
              "Point --openssl at an OpenSSL >= 3.5 binary for full detection.",
              file=sys.stderr)
    targets = list(args.targets)
    if args.targets_file:
        targets += [l.strip() for l in open(args.targets_file)
                    if l.strip() and not l.strip().startswith("#")]
    if not targets:
        ap.error("no targets given")
    os.makedirs(args.out, exist_ok=True)
    if args.jobs > 1:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=args.jobs) as ex:
            results = list(ex.map(lambda t: process_target(args.openssl, args.out, t), targets))
        for r in results:
            print(r)
    else:
        for t in targets:
            print(process_target(args.openssl, args.out, t))


if __name__ == "__main__":
    sys.exit(main())
