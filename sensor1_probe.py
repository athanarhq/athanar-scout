#!/usr/bin/env python3
"""
Sensor 1 reference probe — Athanar Quantum Readiness (reference implementation).

Probes one TLS endpoint and reports, in plain JSON:
  - TLS version + cipher suite actually negotiated
  - key-exchange group actually negotiated (the Sensor-1 core question:
    classical-only, or hybrid post-quantum per IETF RFC 10024?)
  - the server's advertised/supported groups for hybrid KEX (via a forced-group probe)
  - certificate chain facts (subject, issuer, signature algorithm, key, expiry)

Design notes (mirror OSS-COMPONENT-AUDIT.md discipline):
  - openssl is invoked as an EXTERNAL subprocess; its text output is parsed.
    Nothing is linked. Works with any openssl binary via --openssl.
  - For hybrid detection the openssl binary needs the groups: OpenSSL >= 3.5
    has X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024 natively;
    older OpenSSL works with the OQS provider loaded via OPENSSL_CONF.

Usage:
  python3 sensor1_probe.py cloudflare.com
  python3 sensor1_probe.py example.com:8443 --openssl /path/to/openssl
"""
import argparse, ipaddress, json, re, subprocess, sys
from datetime import datetime, timezone

HYBRID_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]  # RFC 10024
PQ_GROUPS = HYBRID_GROUPS + ["MLKEM512", "MLKEM768", "MLKEM1024"]
SHOR_BROKEN_SIG = ("rsa", "ecdsa", "dsa", "ed448", "ed25519")
OBSOLETE_TLS = ("TLSv1", "TLSv1.1", "TLS 1.0", "TLS 1.1", "SSLv3")


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _connect(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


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


def cert_date(s):
    if not s:
        return None
    try:
        return datetime.strptime(" ".join(s.split()), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def run_s_client(openssl, host, port, groups=None, servername=None):
    cmd = [openssl, "s_client", "-connect", _connect(host, port), "-brief"]
    sni = servername or (None if _is_ip(host) else host)  # SNI is a name, not an IP literal
    if sni:
        cmd += ["-servername", sni]
    if groups:
        cmd += ["-groups", ":".join(groups)]
    try:
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=15)
        out = p.stdout + p.stderr
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"") + (e.stderr or b"")
    return out.decode("utf-8", "replace")


def parse_brief(out):
    # Calibrated against OpenSSL 3.5 `s_client -brief` output (verified 2026-10-14):
    # hybrid handshakes print "Negotiated TLS1.3 group: X25519MLKEM768";
    # classical-only handshakes print "Peer Temp Key: X25519, 253 bits" instead.
    r = {}
    m = re.search(r"Protocol(?: version)?\s*:\s*(\S+)", out)
    r["tls_version"] = m.group(1) if m else None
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
    m = re.search(r"Verification(?: error)?:\s*(.+)", out)
    r["verification"] = m.group(1).strip() if m else None
    return r


def get_cert(openssl, host, port, servername=None):
    cmd = [openssl, "s_client", "-connect", _connect(host, port), "-showcerts"]
    sni = servername or (None if _is_ip(host) else host)
    if sni:
        cmd += ["-servername", sni]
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
    # OpenSSL 3.x prints one-line key=value headers (subject=/notBefore=...) AND a -text
    # body (Subject:/Signature Algorithm:). Parse both; verified against 3.5.9 output.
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


def classify(probe, cert):
    raw_group = probe.get("negotiated_group") or ""
    group = raw_group.lower()
    if not raw_group:
        if not probe.get("tls_version") and not probe.get("cipher_suite"):
            return {"key_exchange": "no-tls-response",
                    "findings": ["No TLS handshake completed — target unreachable, filtered, non-TLS, "
                                 "or requires client authentication. Do not treat as a cryptography finding."]}
        return {"key_exchange": "unknown",
                "findings": ["TLS responded, but the negotiated key-exchange group could not be "
                             "determined — analyst review required."]}
    hybrid = raw_group in HYBRID_GROUPS
    pure_pq = group in ("mlkem512", "mlkem768", "mlkem1024")
    sig = (cert.get("signature_algorithm") or "").lower()
    findings = []
    if hybrid:
        findings.append("Hybrid post-quantum key exchange negotiated (RFC 10024) — HNDL-protected in transit.")
        key_exchange = "hybrid-pqc"
    elif pure_pq:
        findings.append(f"Post-quantum key exchange negotiated ({raw_group}) — HNDL-protected in transit.")
        key_exchange = "pqc"
    else:
        findings.append(f"Classical-only key exchange ({raw_group}) — recorded data is harvest-now-decrypt-later exposed.")
        key_exchange = "classical-only"
    if any(s in sig for s in SHOR_BROKEN_SIG):
        findings.append(f"Certificate signature is Shor-vulnerable ({cert.get('signature_algorithm')}) — ML-DSA migration is a roadmap item.")
    if (probe.get("tls_version") or "") in OBSOLETE_TLS:
        findings.append(f"Obsolete TLS version negotiated ({probe.get('tls_version')}) — disable everything below TLS 1.2.")
    exp = cert_date(cert.get("not_after"))
    if exp:
        days = (exp - datetime.now(timezone.utc)).days
        when = exp.strftime("%Y-%m-%d")
        if days < 0:
            findings.append(f"Certificate EXPIRED on {when} — immediate operational and trust risk.")
        elif days <= 30:
            findings.append(f"Certificate expires within 30 days ({when}) — renewal risk inside the migration window.")
    return {"key_exchange": key_exchange, "findings": findings}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", help="host or host:port")
    ap.add_argument("--openssl", default="openssl")
    args = ap.parse_args()
    host, port = split_target(args.target)

    # The three calls are independent — run them concurrently (one latency round).
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=3) as ex:
        f_base = ex.submit(run_s_client, args.openssl, host, port)
        # Forced-hybrid probe: offer ONLY hybrid groups; success => hybrid KEX supported.
        f_forced = ex.submit(run_s_client, args.openssl, host, port, HYBRID_GROUPS)
        f_cert = ex.submit(get_cert, args.openssl, host, port)
        base = parse_brief(f_base.result())
        forced = parse_brief(f_forced.result())
        cert = f_cert.result()
    hybrid_supported = forced.get("negotiated_group") in PQ_GROUPS

    result = {
        "target": _connect(host, port),
        "negotiated": base,
        "hybrid_kex_supported": hybrid_supported,
        "hybrid_negotiated_group_when_forced": forced.get("negotiated_group"),
        "certificate": cert,
        "classification": classify(base if base.get("negotiated_group") else forced, cert),
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    sys.exit(main())
