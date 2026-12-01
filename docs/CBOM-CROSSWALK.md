# Reference Crosswalk — Federal PQC Plan Contents → CBOM (CycloneDX 1.6)
*Version 0.2, 2026-10-18 (v0.1 2026-10-14). Purpose: give any organization
one public mapping from what OMB M-26-15 asks a migration plan to contain, to
how those contents are represented in a standards-based Cryptographic Bill of
Materials.
Technical basis: CycloneDX 1.6 `cryptoProperties` model (checked field-by-field against the
official 1.6 JSON schema); NIST CSOR OID registry; FIPS 203/204/205; IETF RFC 10024 (hybrid
TLS groups) and RFC 9909 (SLH-DSA identifiers).*

*Accuracy pass 2026-10-18: every §1 row was re-checked against the actual text of OMB
M-26-15 (June 24, 2026) — its Appendix B §2 minimum plan contents, §3 required actions, and
Appendix A technical guidance — and every §2–§3 field name, enum, and OID was re-checked
against the CycloneDX 1.6 schema and the NIST CSOR assignments. Corrections from that pass
are itemized in §5.*

## 1. The plan-to-CBOM mapping
M-26-15 Appendix B §2 lists the minimum contents of an agency PQC Migration Plan. The table
maps **every** one of them, plus the inventory the plan's methodology produces (Appendix A §6)
and the dynamic-update cycle (§3D / §4). Rows marked *plan-document content* are honestly
outside the CBOM: the CBOM is the evidence underneath them, not their container.

| M-26-15 plan content (Appendix B §2 unless noted) | CBOM representation |
|---|---|
| Inventory of cryptographic assets (Appendix A §6: the automated inventory is "the foundation of the migration plan") | Per-system/scope CBOMs as source records: `components[]` of type `cryptographic-asset`, each with `cryptoProperties.assetType` ∈ {algorithm, certificate, protocol, related-crypto-material}. Per-system CBOMs feed the **central CBOM** Appendix A §6 requires the automated inventory data to populate — per-system files are the capture unit, the central CBOM is the agency-level aggregate |
| Methodologies and automated tools used for the cryptographic inventory | `metadata.tools` (vendor / name / version) + `metadata.lifecycles` (discovery phase); per-asset sensor provenance in `components[].evidence.occurrences` **where emitted** (see §5, note F). The methodology should name the automation classes the memo itself names (Appendix A §6): SCA analysis of SBOMs, SAST/DAST code scanning, and network scanning of protocols/cipher suites |
| System prioritization strategy with risk-based justification | Derived view, not stored state: rank assets by `algorithmProperties.nistQuantumSecurityLevel` (0 = Shor-broken) × exposure (protocol assets reachable externally) × data shelf-life (plan-side annotation). The justification must address the memo's own priority categories (§3C.2): high-impact systems, High Value Assets, systems with highly sensitive data or judged particularly CRQC-vulnerable, logical-access/PKI systems using Appendix A algorithms, and systems holding data expected to remain mission-sensitive in 2030. The ranking formula is Athanar's derived method, **not** a formula the memo prescribes |
| Timelines and milestones to achieve the migration phases | Target-state CBOMs per phase: same assets re-issued with PQC `oid`s (see §3); diffing consecutive CBOMs = the "dynamic, continuously updated" inventory the memo requires. Phases per §3D of the memo: Phase 1 Strategy/Discovery 2026–2027, Phase 2 Pilots/Early Migration 2027–2028, Phase 3 Prioritized Migration 2028–2030, Phase 4 Signature Migration 2031, Phase 5 Full Migration 2035 — with the objective of mitigating as much quantum risk as feasible by Dec 31, 2030. (Appendix B §2 as printed says "all three migration phases" while §3D defines five; this crosswalk follows §3D — see §5, note A) |
| Timelines and milestones for testing and deployment to meet the TLS 1.3 support deadline | Protocol assets (`protocolProperties.type` = tls, `version`) tracked per phase; the deadline is TLS 1.3 support **no later than Jan 2, 2030** (Appendix A §4, citing EO 14306). Hybrid key exchange in TLS 1.3 is the standard PQC deployment mechanism the timeline delivers |
| Plan for implementing a cryptographic-agile architecture | *Partly CBOM, partly plan-document content.* The CBOM evidences current agility: `protocolProperties.cipherSuites[]` shows what is actually negotiated and which algorithms are swappable via bom-ref. The architecture itself — provider-based libraries (e.g. OpenSSL 3.x providers), configuration-driven algorithm selection, cipher-suite negotiation without downgrade, agile KMS/HSM (Appendix A §5) — is plan text the CBOM supports but does not contain |
| Third-party coordination plan | *Plan-document content, CBOM-evidenced.* The CBOM identifies the parties coordination must reach: `certificateProperties.issuerName` (the CA/PKI provider), `metadata.tools` vendors, and the FedRAMP/cloud shared-responsibility parties the memo names (§3C.4). Commitments, responsibilities, and escalation paths are plan text |
| Estimate of funding and personnel resources required | *Plan-document content (not CBOM)* — generated from asset counts by tier; the CBOM is the evidence underneath the estimate |
| Risk management strategy for the migration period | *Plan-document content (not CBOM).* The CBOM supplies its inputs: quantum security levels, external exposure, certificate expiry horizons (`notValidAfter`), and systems incapable of PQC/hybrid support flagged for replacement or decommissioning (§3C.3) |
| Section defining governance roles and responsibilities | *Plan-document content (not CBOM).* The memo requires clearly defined roles beyond the CIO/CISO (§3C.1) and gives a sample allocation in Appendix B §1 (CIO/CISO, CFO, PQC Migration Lead, Technical Lead, Security Architect, system owners, program offices). No CBOM field carries this |
| Progress reporting / plan revision evidence — **not an Appendix B §2 minimum element** (derived from §3D "dynamic document" + §4 OMB/ONCD progress assessment) | CBOM diffs over time: % of assets at quantum security level ≥ 3, certificates re-issued, protocols hybrid-enabled. Included because the memo treats the plan as a living document OMB will assess — not because Appendix B lists it as a plan section |

## 2. Authoring rules per asset type
- **algorithm** — `algorithmProperties`: `primitive` (schema enum: kem / signature / ae / hash / key-agree / block-cipher / pke / kdf / mac / drbg / stream-cipher / xof / combiner / other / unknown),
  `parameterSetIdentifier` (e.g. "768", "2048"), `cryptoFunctions`, `classicalSecurityLevel`,
  `nistQuantumSecurityLevel`, `certificationLevel` (**an array** of schema-enum values —
  FIPS 140-1/-2/-3 levels, CC-EAL levels, `none`, etc.); the algorithm's OID rides in **`cryptoProperties.oid`** (there is no component-level
  `oid` field in spec 1.6 — verified against the official schema 2026-10-14, re-verified 2026-10-18). **Never** emit an unclassifiable
  algorithm with a fabricated level — minimal properties + a finding instead.
  *Level semantics:* `nistQuantumSecurityLevel` is the NIST security strength category
  (schema: integer, 0–6 permitted; the categories in use are 0–5, where 0 = no category met).
  For hashes the category is collision-resistance-based (SHA-256 = 2, SHA-384 = 4); for
  symmetric ciphers it is key-search-based (AES-128 = 1, AES-192 = 3, AES-256 = 5).
- **certificate** — `certificateProperties`: `subjectName`, `issuerName`, `notValidBefore`,
  `notValidAfter`, `signatureAlgorithmRef` → the signing algorithm asset, `subjectPublicKeyRef`
  → the key asset, `certificateFormat` (schema examples spell it "X.509"; a free string —
  pick one casing and use it consistently), certificate extensions in the singular
  `certificateExtension` field as needed.
- **protocol** — `protocolProperties`: `type` (tls/ssh/ipsec…), `version`, `cipherSuites[]`
  (each suite: `name` + **`algorithms`** — the schema's field name for the bom-ref array
  pointing at the KEM/signature/AEAD assets actually negotiated; verified 2026-10-14, re-verified 2026-10-18).
  A hybrid
  group (e.g. X25519MLKEM768) has no single OID: represent it as the cipher-suite/group name
  with refs to **both** constituent algorithm assets — this is the honest encoding and the
  one tooling should standardize on. (Hybrid groups are standardized in IETF **RFC 10024**,
  Aug 2026: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 — detection and this
  crosswalk cover all three; re-verified against the RFC text 2026-10-18.)
- **related-crypto-material** — `relatedCryptoMaterialProperties`: `type`, `id`, `state`,
  `size`, `format`, `algorithmRef`, `securedBy`, creation/activation/update/expiration dates. **The `value`
  field is never populated. A CBOM describes key material; it never contains it.**

## 3. OID quick table (NIST CSOR)
| Algorithm | OID | Quantum level |
|---|---|---|
| ML-KEM-512 / -768 / -1024 (FIPS 203) | 2.16.840.1.101.3.4.4.1 / .2 / .3 | 1 / 3 / 5 |
| ML-DSA-44 / -65 / -87 (FIPS 204) | 2.16.840.1.101.3.4.3.17 / .18 / .19 | 2 / 3 / 5 |
| SLH-DSA-SHA2-128s…256f (FIPS 205) | 2.16.840.1.101.3.4.3.20 – .25 (in parameter-set order 128s, 128f, 192s, 192f, 256s, 256f) | 1 / 3 / 5 by size (128→1, 192→3, 256→5) |
| SLH-DSA-SHAKE-128s…256f (FIPS 205) | 2.16.840.1.101.3.4.3.26 – .31 (same order) | 1 / 3 / 5 by size (128→1, 192→3, 256→5) |
| RSA (any size) | 1.2.840.113549.1.1.1 | **0 — Shor-broken** |
| EC public keys (ECDSA / ECDH, any curve) | 1.2.840.10045.2.1 (id-ecPublicKey — the public-key algorithm OID; ECDSA *signature* OIDs are the separate 1.2.840.10045.4.3.x family, and ECDH has no distinct OID) | **0 — Shor-broken** |
| AES-256-GCM | 2.16.840.1.101.3.4.1.46 | 5 (NIST category 5 = AES-256 key-search equivalence; acceptable) |
| SHA-384 | 2.16.840.1.101.3.4.2.9 | 4 (NIST category 4 = SHA-384 collision-resistance equivalence) |

## 4. Worked example (abridged) — one endpoint, before → after
Before (legacy): a `protocol` asset (tls 1.3) whose cipher suite refs an `algorithm` asset
RSA-2048 (`oid` 1.2.840.113549.1.1.1, `nistQuantumSecurityLevel`: 0) and a `certificate`
asset pointing at it → the plan view flags Tier 1 automatically.
After (hybrid pilot): the same protocol asset's suite refs X25519 + ML-KEM-768
(`oid` 2.16.840.1.101.3.4.4.2, level 3) → the diff between the two CBOMs **is** the
migration evidence.

## 5. Accuracy-pass notes (2026-10-18, v0.1 → v0.2)
Checked line-by-line against: OMB M-26-15 full text (whitehouse.gov PDF, June 24, 2026);
the CycloneDX 1.6 JSON schema (`bom-1.6.schema.json`); RFC 10024 and RFC 9909 texts;
NIST CSOR OID assignments as implemented in OpenSSL 3.5 / oqs-provider listings.

**Corrected in v0.2:**
- **A. Missing plan elements added.** v0.1's §1 covered 6 topics; Appendix B §2 lists 9
  minimum contents. v0.2 adds the four v0.1 omitted entirely — crypto-agility architecture,
  third-party coordination, risk management strategy, governance roles — and splits the
  TLS 1.3 timeline out as its own element. *Source-text discrepancy:* Appendix B §2 as printed
  requires timelines for "all three migration phases," but §3D of the same memo defines
  five phases; v0.2 follows §3D and says so in the table.
- **B. "Progress reporting" re-labeled.** It is not an Appendix B §2 minimum plan element;
  v0.2 marks it derived (§3D dynamic document + §4 assessment) instead of presenting it
  as required plan content.
- **C. Central-CBOM reconciliation.** v0.1 said "one CBOM per system/scope" without noting
  Appendix A §6 requires the inventory data to populate a *central* CBOM. v0.2 states both:
  per-system capture, central aggregate.
- **D. Prioritization grounded in the memo's categories.** v0.1's formula stood alone;
  v0.2 adds the §3C.2 priority categories the justification must address and labels the
  formula as Athanar's method, not the memo's.
- **E. Schema precision.** `certificationLevel` is an array (incl. CC-EAL values), not a
  scalar enum; certificate extensions ride in the singular `certificateExtension` field;
  `relatedCryptoMaterialProperties` also carries `format` and an update date; level
  semantics for hashes vs. ciphers spelled out; `certificateFormat` casing noted as a
  free string with "X.509" as the schema's example spelling.
- **F. OID-table precision.** SLH-DSA levels tightened from "1–5 by parameter set" to
  1/3/5 by size, with the OID ranges given in parameter-set order (RFC 9909); the EC row
  re-labeled — 1.2.840.10045.2.1 is id-ecPublicKey, not an ECDSA/ECDH OID per se.

**Verified unchanged (re-checked, correct as written in v0.1):** all ML-KEM, ML-DSA,
AES-256-GCM, SHA-384, and RSA OIDs; ML-KEM/ML-DSA quantum levels; the `cryptoProperties.oid`
placement; the `cipherSuites[].algorithms` field name; the assetType enum; the hybrid-group
encoding and RFC 10024's three groups; the Mar 19, 2027 CBOM minimum-elements date
(EO 14412 §5(d), 270 days); the rule that `relatedCryptoMaterialProperties.value` is never
populated.
