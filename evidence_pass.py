#!/usr/bin/env python3
"""
Athanar Scout — 31-questions evidence pass (v0.2.0, Athanar, 2026-12-04).

Companion to scout.py. Given one target's probe result (the dict scout.probe()
returns), grade all 31 questions from "Post-quantum questions to ask your
vendors" (ASD ACSC / CISA / NSA, LATICE phases: Locate 8, Assess 6, Triage 5,
Implement 6, Communicate 6) against what the measurement actually shows:

  - answered-from-measurement: the probe data, on its own, answers the
    question for the measured endpoint, with the evidence cited field+value.
  - partial: the probe data answers part of the question; the entry states
    which part, cites the evidence, and names what is still missing.
  - requires-a-human-answer: no endpoint measurement can answer it (vendor
    process, roadmap, licensing, governance...). No evidence is cited,
    because there is none — inventing some would be the failure mode this
    pass exists to prevent.

HARD RULE (the product is the honesty): every question asks about a vendor's
whole estate, products, or commitments, while Scout measures one public
endpoint's negotiated TLS. So a full "answered" is rare-to-never, most
Locate/Assess/Triage/Implement questions land at partial (the measured
present state is real evidence; the plan/commitment half is not measurable),
and the Communicate phase is almost entirely human. If the endpoint did not
complete a TLS handshake, nothing was measured and all 31 are human.

Usage (standalone, over saved probe records):
  python3 evidence_pass.py probe-result.json [more.json ...] [--out DIR]
Accepts the dict scout.probe() returns, a sensor1_probe.py result, or the
readiness-index fixture wrapper ({"probe": {...}, ...}).
"""
import argparse, json, os, sys
from datetime import datetime, timezone

VERSION = "0.2.0"
ANSWERED = "answered-from-measurement"
PARTIAL = "partial"
HUMAN = "requires-a-human-answer"

# Question wording follows the source guidance (see 31-QUESTIONS-PACK).
QUESTIONS = [
    ("L1", "Locate", "Do you maintain a current inventory of cryptographic dependencies, such as a CBOM or equivalent artefact?"),
    ("L2", "Locate", "Where is cryptography implemented?"),
    ("L3", "Locate", "Is any cryptography hardcoded, fixed or hardware-bound?"),
    ("L4", "Locate", "Do third-party dependencies introduce cryptography?"),
    ("L5", "Locate", "How is cryptography updated?"),
    ("L6", "Locate", "Do your products or services rely on hardware roots of trust?"),
    ("L7", "Locate", "How is firmware authenticity verified?"),
    ("L8", "Locate", "Can the firmware and boot processes be updated to support PQC signature schemes?"),
    ("A1", "Assess", "Which customer data flows rely on traditional asymmetric cryptography?"),
    ("A2", "Assess", "What assumptions does your product or service make about the lifespan of the data it processes or stores, and how can customers configure or manage those lifespans?"),
    ("A3", "Assess", "Do you have a documented, product- or service-specific assessment of CRQC risks?"),
    ("A4", "Assess", "Do you distinguish between signing, encryption and authentication risks?"),
    ("A5", "Assess", "Can customers choose stronger cryptographic settings today?"),
    ("A6", "Assess", "What authentication mechanisms rely on traditional asymmetric cryptography?"),
    ("T1", "Triage", "Which products or services will be PQC-ready early enough to support customer rollout before the end of 2030?"),
    ("T2", "Triage", "Which components require hardware replacement or re-architecture?"),
    ("T3", "Triage", "Do you support PQ/T hybrid modes as a temporary transition mechanism, and how and when will you transition to PQC-only?"),
    ("T4", "Triage", "How do you consider customer risk when prioritising PQC transition activities?"),
    ("T5", "Triage", "What internal governance arrangements oversee your PQC transitions?"),
    ("I1", "Implement", "Which PQC algorithms will you support, and when will support be generally available to customers?"),
    ("I2", "Implement", "Is your PQC implementation production-ready and available for customer use?"),
    ("I3", "Implement", "How do you validate and maintain cryptographic libraries?"),
    ("I4", "Implement", "How will key management, certificate sizes and lifecycle processes change under PQC?"),
    ("I5", "Implement", "How do customers enable PQC in your product or service?"),
    ("I6", "Implement", "Is PQC included in base licensing?"),
    ("C1", "Communicate", "How are customers notified of cryptographic changes?"),
    ("C2", "Communicate", "Do you provide customers with PQC transition guides?"),
    ("C3", "Communicate", "How will traditional cryptography be deprecated, including any temporary use of PQ/T hybrid approaches?"),
    ("C4", "Communicate", "Are your support and engineering teams trained to support PQC?"),
    ("C5", "Communicate", "Does your roadmap align with relevant guidance and support PQC transition by the end of 2030?"),
    ("C6", "Communicate", "Do you contribute to or track relevant standards bodies, and how does this influence your roadmap?"),
]
QUESTION_TEXT = {qid: text for qid, _, text in QUESTIONS}


def _ev(source, field, value):
    return {"source": source, "field": field, "value": value}


def _parse_date(s):
    if not s:
        return None
    try:
        return datetime.strptime(" ".join(s.split()), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def normalize(res):
    """Accept scout.probe() dicts and sensor1_probe.py results alike."""
    r = dict(res)
    if "hybrid_supported" not in r and "hybrid_kex_supported" in r:
        r["hybrid_supported"] = r["hybrid_kex_supported"]
    if not r.get("display"):
        r["display"] = r.get("target") or f"{r.get('host', '?')}:{r.get('port', 443)}"
    r.setdefault("negotiated", {})
    r.setdefault("certificate", {})
    return r


def build_evidence_pass(res, cbom=None, classification=None, as_of=None):
    """Grade the 31 questions against one probe result.

    res: a probe-result dict (scout.probe() shape; see normalize()).
    cbom/classification: pass scout.build_cbom()'s outputs if already
    computed; otherwise they are computed here.
    as_of: evaluation instant for certificate-expiry arithmetic
    (defaults to now; tests pin it to the measurement date).
    """
    import scout  # lazy: scout.py imports this module; avoid a cycle
    res = normalize(res)
    if cbom is None or classification is None:
        cbom, classification, _findings = scout.build_cbom(res)
    as_of = as_of or datetime.now(timezone.utc)

    neg, cert = res["negotiated"], res["certificate"]
    group = neg.get("negotiated_group")
    hybrid_supported = bool(res.get("hybrid_supported"))
    group_algs = scout.GROUP_TABLE.get(group, [])
    pq_kem_algs = [a for a in group_algs if a[1] == "kem" and a[5] >= 1]
    pq_in_use = classification in ("hybrid-pqc", "pqc")
    reached = bool(neg.get("tls_version") or neg.get("cipher_suite") or group)
    sig_alg = cert.get("signature_algorithm")
    validity_days = None
    nb, na = _parse_date(cert.get("not_before")), _parse_date(cert.get("not_after"))
    if nb and na:
        validity_days = (na - nb).days
    days_to_expiry = (na - as_of).days if na else None

    def cbom_component(ref):
        for c in cbom.get("components", []):
            if c.get("bom-ref") == ref:
                return c
        return None

    def entry(qid, status, evidence, note, missing=None):
        e = {"id": qid, "phase": dict((q, p) for q, p, _ in QUESTIONS)[qid],
             "question": QUESTION_TEXT[qid], "status": status,
             "evidence": evidence, "note": note}
        if missing:
            e["missing"] = missing
        return e

    def human(qid, note):
        return entry(qid, HUMAN, [], note)

    if not reached:
        note = ("Endpoint did not complete a TLS handshake (classification: "
                f"{classification}); no measurement exists for this endpoint, "
                "so no part of any question can be answered from measurement.")
        questions = [human(qid, note) for qid, _, _ in QUESTIONS]
        return _assemble(res, classification, questions, as_of)

    q = {}

    # ---- Locate -------------------------------------------------------------
    n_assets = len(cbom.get("components", []))
    q["L1"] = entry("L1", PARTIAL,
        [_ev("cbom", "bomFormat/specVersion", "CycloneDX 1.6"),
         _ev("cbom", "components.count", n_assets),
         _ev("probe", "display", res["display"])],
        "Scout produced a CycloneDX 1.6 CBOM for this endpoint from live "
        "probing, so this endpoint's in-transit cryptography (protocol, "
        "key-exchange, signature and certificate assets) is inventoried as "
        "of the scan.",
        "Whether the vendor maintains its own current inventory, and coverage "
        "of internal systems, data at rest, and embedded/third-party "
        "components — the scan covers this public endpoint only.")
    q["L2"] = entry("L2", PARTIAL,
        [_ev("probe", "negotiated.tls_version", neg.get("tls_version")),
         _ev("probe", "negotiated.cipher_suite", neg.get("cipher_suite")),
         _ev("cbom", "components[proto-tls].evidence.occurrences[0].location", res["display"])],
        "Cryptography is located by measurement at one layer: the TLS "
        "termination of this public endpoint, with the protocol and suite it "
        "actually negotiates.",
        "The application, operating-system, middleware, hardware and "
        "firmware layers — none are visible to an endpoint probe.")
    q["L3"] = human("L3",
        "Whether cryptography is hardcoded, fixed or hardware-bound cannot "
        "be determined from a TLS handshake; it requires vendor disclosure "
        "or internal review.")
    if cert.get("issuer"):
        q["L4"] = entry("L4", PARTIAL,
            [_ev("probe", "certificate.issuer", cert["issuer"])],
            "One third-party cryptographic dependency is measured directly: "
            "the issuing certificate authority in this endpoint's trust chain.",
            "Software and library dependencies that introduce cryptography "
            "(TLS stacks, crypto libraries, embedded components) are not "
            "visible to an endpoint probe.")
    else:
        q["L4"] = human("L4",
            "No certificate could be read from this endpoint, so not even the "
            "issuing CA is measured; library/dependency disclosure is a vendor "
            "answer in any case.")
    q["L5"] = human("L5",
        "Update channels, patch processes and support commitments are vendor "
        "process; a handshake does not reveal them.")
    q["L6"] = human("L6",
        "Hardware roots of trust sit below the TLS layer and are not "
        "observable from an endpoint probe.")
    q["L7"] = human("L7",
        "Firmware signing mechanisms (Secure Boot / UEFI and their signature "
        "algorithms) are not observable from a TLS handshake.")
    q["L8"] = human("L8",
        "Whether firmware and boot processes can be updated to PQC signature "
        "schemes is a vendor/device property, not measurable at the endpoint.")

    # ---- Assess -------------------------------------------------------------
    if pq_in_use:
        a1_note = (f"The measured flow — the TLS session to this endpoint — "
                   f"negotiates {group} by default, so its key establishment "
                   "does not rely solely on traditional asymmetric cryptography.")
    else:
        a1_note = (f"The measured flow — the TLS session to this endpoint — "
                   f"establishes keys with traditional asymmetric cryptography "
                   f"({group}); recorded data is harvest-now-decrypt-later "
                   "exposed.")
    q["A1"] = entry("A1", PARTIAL,
        [_ev("probe", "negotiated.negotiated_group", group),
         _ev("probe", "negotiated.cipher_suite", neg.get("cipher_suite")),
         _ev("scout", "classification", classification)],
        a1_note,
        "All other customer data flows and interfaces, and what data "
        "actually traverses each — the probe measures this endpoint's "
        "handshake only.")
    q["A2"] = human("A2",
        "Data-lifespan assumptions and customer retention controls are "
        "product policy; nothing in a handshake measures them.")
    q["A3"] = human("A3",
        "Whether the vendor holds a documented CRQC risk assessment is not "
        "measurable. Scout's classification and findings for this endpoint "
        "are inputs an assessor would use, not the vendor's document.")
    a4_ev = [_ev("probe", "negotiated.negotiated_group", group),
             _ev("probe", "certificate.signature_algorithm", sig_alg),
             _ev("probe", "negotiated.peer_signature", neg.get("peer_signature"))]
    q["A4"] = entry("A4", PARTIAL, a4_ev,
        "For this endpoint the three uses are measured separately: key "
        f"establishment ({group}), signing ({sig_alg}), and handshake "
        f"authentication ({neg.get('peer_signature')}) — each with its own "
        "algorithm and quantum exposure in the CBOM.",
        "The vendor's own risk assessment per track, with its timelines and "
        "mitigation strategies.")
    if pq_in_use:
        a5_note = ("The strongest measured setting is already in force: the "
                   "endpoint negotiates post-quantum key exchange by default.")
    elif hybrid_supported:
        a5_note = ("A stronger setting exists at this endpoint today: offered "
                   "only post-quantum groups, the endpoint negotiates one — "
                   "but it does not select post-quantum by default.")
    else:
        a5_note = ("No stronger post-quantum setting was measured: the "
                   "forced post-quantum probe did not negotiate a PQ group.")
    q["A5"] = entry("A5", PARTIAL,
        [_ev("probe", "hybrid_supported", hybrid_supported),
         _ev("probe", "negotiated.negotiated_group", group)],
        a5_note,
        "Whether the stronger setting is a documented, customer-selectable "
        "configuration across the product or service — the probe measures "
        "endpoint behaviour, not a settings catalogue.")
    a6_ev = [_ev("probe", "certificate.signature_algorithm", sig_alg),
             _ev("probe", "certificate.public_key_algorithm", cert.get("public_key_algorithm")),
             _ev("probe", "certificate.public_key_bits", cert.get("public_key_bits")),
             _ev("probe", "negotiated.peer_signature", neg.get("peer_signature"))]
    if sig_alg or neg.get("peer_signature"):
        q["A6"] = entry("A6", PARTIAL, a6_ev,
            "This endpoint's TLS server authentication is measured: an X.509 "
            f"certificate ({sig_alg}, {cert.get('public_key_bits')}-bit "
            f"{cert.get('public_key_algorithm')}) issued by "
            f"{cert.get('issuer')}, with handshake authentication via "
            f"{neg.get('peer_signature')}.",
            "Other authentication mechanisms (smartcards, tokens, client "
            "certificates, API credentials) and certificate lifecycle / "
            "replacement timelines.")
    else:
        q["A6"] = human("A6",
            "No certificate or handshake signature could be read from this "
            "endpoint, so no authentication mechanism is measured.")

    # ---- Triage -------------------------------------------------------------
    q["T1"] = human("T1",
        "Product readiness commitments and dates are the vendor's roadmap; "
        "today's measured state (see I1/I2) is evidence about the present, "
        "not a commitment about 2030.")
    q["T2"] = human("T2",
        "Which components need hardware replacement or re-architecture is "
        "an internal property of the vendor's systems, invisible to an "
        "endpoint probe.")
    if pq_in_use:
        t3_note = (f"Hybrid support is measured, not claimed: the endpoint "
                   f"negotiates {group} by default, and post-quantum groups "
                   "are accepted when offered.")
    elif hybrid_supported:
        t3_note = ("Hybrid support is measured, not claimed: offered only "
                   "post-quantum groups, the endpoint negotiates one — "
                   "though its default negotiation remains classical.")
    else:
        t3_note = ("No hybrid support was measured: the forced post-quantum "
                   "probe did not negotiate a PQ group, and the default "
                   f"negotiation is classical ({group}).")
    q["T3"] = entry("T3", PARTIAL,
        [_ev("probe", "hybrid_supported", hybrid_supported),
         _ev("probe", "negotiated.negotiated_group", group)],
        t3_note,
        "The de-hybridisation plan: how and when the vendor will transition "
        "from hybrid to PQC-only.")
    q["T4"] = human("T4",
        "Prioritisation method is a documented vendor process; it cannot be "
        "observed from outside.")
    q["T5"] = human("T5",
        "Governance arrangements (owners, forums, review cadence) are "
        "internal and not measurable at an endpoint.")

    # ---- Implement ----------------------------------------------------------
    if pq_kem_algs:
        i1_ev = [_ev("probe", "negotiated.negotiated_group", group)]
        for (name, _prim, oid, _param, _cl, qlevel) in pq_kem_algs:
            ref = "alg-" + name.lower().replace(" ", "-")
            comp = cbom_component(ref)
            if comp:
                ap = comp["cryptoProperties"]["algorithmProperties"]
                i1_ev.append(_ev("cbom", f"components[{ref}].algorithmProperties.nistQuantumSecurityLevel",
                                 ap.get("nistQuantumSecurityLevel")))
            i1_ev.append(_ev("cbom", f"algorithm asset {name}", f"oid {oid}, NIST quantum security level {qlevel}"))
        i1_note = (f"PQC algorithms in production use on this endpoint today "
                   f"are measured: {', '.join(a[0] for a in pq_kem_algs)} "
                   f"(inside {group}).")
    else:
        i1_ev = [_ev("probe", "negotiated.negotiated_group", group),
                 _ev("probe", "hybrid_supported", hybrid_supported)]
        i1_note = ("No PQC algorithm is in use on this endpoint: the default "
                   f"negotiation is classical ({group}) and the forced "
                   "post-quantum probe did not negotiate a PQ group.")
    q["I1"] = entry("I1", PARTIAL, i1_ev, i1_note,
        "The vendor's committed algorithm support list and general-"
        "availability dates across its products.")
    if pq_in_use:
        i2_note = ("Post-quantum key exchange is live in production on this "
                   "public endpoint — it is what the default handshake "
                   "negotiates, measured directly.")
    else:
        i2_note = ("No post-quantum cryptography is in production use on "
                   "this endpoint: the default handshake is classical.")
    q["I2"] = entry("I2", PARTIAL,
        [_ev("probe", "negotiated.negotiated_group", group),
         _ev("scout", "classification", classification)],
        i2_note,
        "Release and support status: whether this is a supported, "
        "customer-deployable release with production guidance and support "
        "arrangements.")
    q["I3"] = human("I3",
        "The probe does not identify or fingerprint the endpoint's TLS "
        "library, and library validation/maintenance is a vendor attestation "
        "in any case.")
    cert_facts = [v for v in (sig_alg, cert.get("public_key_bits"),
                              cert.get("not_before"), cert.get("not_after")) if v]
    if cert_facts:
        if days_to_expiry is None:
            expiry_clause = "."
        elif days_to_expiry < 0:
            expiry_clause = (f", and EXPIRED {-days_to_expiry} days before "
                             "the evaluation date.")
        else:
            expiry_clause = (f", expiring in {days_to_expiry} days as of "
                             "the evaluation date.")
        i4_note = (f"The current certificate baseline — the 'from' state of "
                   f"any PQC change — is measured: {sig_alg}, "
                   f"{cert.get('public_key_bits')}-bit "
                   f"{cert.get('public_key_algorithm')}, issued by "
                   f"{cert.get('issuer')}, validity window "
                   f"{validity_days} days" + expiry_clause)
        q["I4"] = entry("I4", PARTIAL,
            [_ev("probe", "certificate.signature_algorithm", sig_alg),
             _ev("probe", "certificate.public_key_bits", cert.get("public_key_bits")),
             _ev("probe", "certificate.not_before", cert.get("not_before")),
             _ev("probe", "certificate.not_after", cert.get("not_after")),
             _ev("probe", "certificate.issuer", cert.get("issuer"))],
            i4_note,
            "How key management, certificate sizes and lifecycle processes "
            "WILL change under PQC (ML-DSA sizes, operational impact, support "
            "in production) — the vendor's impact assessment.")
    else:
        q["I4"] = human("I4",
            "No certificate could be read from this endpoint, so not even "
            "the current size/lifecycle baseline is measured.")
    if pq_in_use:
        i5_note = ("Enablement state is measured: no customer action is "
                   "needed for this endpoint — post-quantum key exchange is "
                   "what the default handshake negotiates.")
    elif hybrid_supported:
        i5_note = ("Enablement state is measured: post-quantum key exchange "
                   "is available at this endpoint when offered, so enablement "
                   "is a server-side configuration choice, not a capability gap.")
    else:
        i5_note = ("Enablement state is measured: no post-quantum path was "
                   "negotiated at this endpoint, by default or when forced.")
    q["I5"] = entry("I5", PARTIAL,
        [_ev("probe", "negotiated.negotiated_group", group),
         _ev("probe", "hybrid_supported", hybrid_supported)],
        i5_note,
        "The documented customer procedure: configuration steps, "
        "prerequisites, and compatibility/interoperability notes.")
    q["I6"] = human("I6",
        "Licensing terms are commercial facts; no measurement speaks to them.")

    # ---- Communicate --------------------------------------------------------
    q["C1"] = human("C1",
        "Notification channels for cryptographic changes are vendor "
        "communications process, not endpoint behaviour.")
    q["C2"] = human("C2",
        "Whether the vendor provides transition guides is a documentation "
        "question. (This evidence pass is Athanar's artefact, not the "
        "vendor's guide.)")
    q["C3"] = entry("C3", PARTIAL,
        [_ev("probe", "negotiated.negotiated_group", group),
         _ev("probe", "certificate.signature_algorithm", sig_alg),
         _ev("scout", "classification", classification)],
        "The object of any deprecation plan is measured and inventoried: "
        f"the traditional cryptography this endpoint runs today (key "
        f"exchange {group}; certificate signature {sig_alg}) is enumerated "
        "in the CBOM.",
        "The deprecation plan itself: warning periods, support windows, "
        "interim hybrid policy and the final PQC-only removal dates.")
    q["C4"] = human("C4",
        "Staff training and runbook readiness are internal vendor facts.")
    q["C5"] = human("C5",
        "Roadmap alignment with guidance and 2030 milestones is the "
        "vendor's plan; measurement speaks to today only.")
    q["C6"] = human("C6",
        "Standards-body participation is a vendor activity record. (Use of "
        "the RFC 10024 standard groups, where measured, is recorded under "
        "T3/I1 — adoption is measurable, participation is not.)")

    questions = [q[qid] for qid, _, _ in QUESTIONS]
    return _assemble(res, classification, questions, as_of)


def _assemble(res, classification, questions, as_of):
    summary = {ANSWERED: 0, PARTIAL: 0, HUMAN: 0}
    for e in questions:
        summary[e["status"]] += 1
    summary["total"] = len(questions)
    return {
        "tool": {"vendor": "Athanar", "name": "athanar-scout-evidence-pass",
                 "version": VERSION},
        "target": res["display"],
        "classification": classification,
        "evaluated_at": as_of.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "method": ("Each of the 31 ASD ACSC/CISA/NSA vendor questions graded "
                   "against Scout's negotiated-handshake probe of this single "
                   "public endpoint. Statuses: answered-from-measurement / "
                   "partial / requires-a-human-answer. Evidence cites probe "
                   "or CBOM field + value; a question with no measurable part "
                   "cites none."),
        "summary": summary,
        "questions": questions,
    }


def render_text(ep):
    s = ep["summary"]
    lines = [f"31-questions evidence pass — {ep['target']} "
             f"({ep['classification']})",
             f"Evaluated {ep['evaluated_at']} · Athanar Scout evidence pass v{VERSION}",
             f"Answered from measurement: {s[ANSWERED]} · Partial: {s[PARTIAL]} "
             f"· Requires a human answer: {s[HUMAN]} · Total: {s['total']}",
             ""]
    phase = None
    for e in ep["questions"]:
        if e["phase"] != phase:
            phase = e["phase"]
            lines.append(f"== {phase} ==")
        lines.append(f"[{e['status']}] {e['id']}. {e['question']}")
        lines.append(f"    {e['note']}")
        for ev in e["evidence"]:
            lines.append(f"    evidence: {ev['source']}.{ev['field']} = {ev['value']}")
        if e.get("missing"):
            lines.append(f"    missing: {e['missing']}")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Athanar Scout — 31-questions evidence pass")
    ap.add_argument("inputs", nargs="+", help="saved probe-result JSON files")
    ap.add_argument("--out", default=".", help="directory for .evidence.json/.evidence.txt")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    for path in args.inputs:
        with open(path) as f:
            data = json.load(f)
        res = data.get("probe", data) if isinstance(data, dict) else data
        ep = build_evidence_pass(res)
        base = os.path.splitext(os.path.basename(path))[0]
        with open(os.path.join(args.out, base + ".evidence.json"), "w") as f:
            json.dump(ep, f, indent=2)
        with open(os.path.join(args.out, base + ".evidence.txt"), "w") as f:
            f.write(render_text(ep))
        print(render_text(ep))


if __name__ == "__main__":
    sys.exit(main())
