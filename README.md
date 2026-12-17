# Banking TPRM | Security-hardened synthetic pilot (not production-authorised)

**This package applies concrete hardening controls to the existing six-phase demonstration. It is RESTRICTED to synthetic data. It does not assert production certification, verified regulatory compliance, real bank model validation or reliable LLM extraction.**

## Quick start
Use Python 3.11 or 3.12 in a virtual environment.

```bash
python -m pip install -r requirements.txt
python -m unittest discover -p 'test_*.py'
python release_pipeline.py --source synthetic_tprm --releases pilot_releases --as-of 2026-01-01
```

The last command creates a newly versioned release with outputs for Phases 2-6, validated counts and a `release_manifest.json`. It additionally **excludes `ground_truth/`** from the published runtime snapshot. Prior releases are not overwritten. A failed run deletes its temporary staging directory.

### Launch the *local synthetic demo* (no login)

```bash
TPRM_DEMO_MODE=1 TPRM_DATA_ROOT=. streamlit run phase6_dashboard.py --server.address 127.0.0.1
```

**Do not expose demo mode to the internet, containers with public ingress, or shared networks**. It intentionally bypasses authentication and is suitable only for fictional data on a developer workstation.

### Login-enabled dashboard

- Configure Streamlit native OIDC login to an institution-approved identity provider. See `.streamlit/secrets.toml.example`, but inject the actual secrets from an approved vault and do not commit them.
- Set `TPRM_AUTHORISED_USERS` to a comma-separated allow-list of authorised **OIDC-authenticated email addresses**. Without a valid login **and** an explicit allow-list entry, the app denies access. This does not implement advanced role-based permissions or identity life-cycle management.
- Set `TPRM_DATA_ROOT` to a validated, **HMAC-signed release snapshot** and supply the matching `TPRM_RELEASE_SIGNING_KEY` from the approved secrets manager. The authenticated dashboard refuses unsigned, altered or incomplete releases.
- Keep the private reverse proxy, identity provider configuration, network restrictions, server controls and observability under infrastructure management. Never trust a caller-supplied email header.

Example environment (securely configured with real OIDC settings):

```bash
export TPRM_AUTHORISED_USERS='alice@example.internal,bob@example.internal'
export TPRM_DATA_ROOT='/secure/tprm/releases/snapshot_<approved-version>'
export TPRM_RELEASE_SIGNING_KEY='INJECT_32_PLUS_RANDOM_CHARACTERS_FROM_VAULT'
streamlit run phase6_dashboard.py --server.address 127.0.0.1
```

## Release manifest and audit telemetry

- Input files: allow-listed extensions, per-file and total size limits, no symlinks, exactly **60 synthetic contracts** with fictional labels, unique names and SHA-256 checksums.
- The staged copy is verified against the original input inventory before processing. A signed runtime snapshot is required for an authenticated dashboard; demo mode bypasses this check and is for local fictional data only. Release publication uses an atomic **rename on the same filesystem**, and source/outputs may be enumerated and hashed.
- `TPRM_RELEASE_SIGNING_KEY` (>=32 characters) enables an **HMAC-SHA256 release manifest signature**. Unsigned pilot manifests are supported but explicitly marked unverifiable. Use a *secret stored outside the repository*. Avoid key rotation without an old-key verification process.
- `audit_ledger.py` stores permitted **machine event types** in a chained HMAC log with SQLite update/delete triggers. This is a prototype of tamper evidence, **not** proof of a real person's identity, legal approval, WORM retention or protection against an administrator replacing the database.

```bash
export TPRM_AUDIT_HMAC_KEY='INJECT_32_PLUS_RANDOM_CHARACTERS_FROM_VAULT'
python audit_ledger.py --db /secure/tprm/telemetry.db --record-release pilot_releases/<snapshot>/release_manifest.json
python audit_ledger.py --db /secure/tprm/telemetry.db --verify
```

## Deliberate fail-closed boundary

`python release_pipeline.py ... --production` **refuses**. The `HardeningPolicy` also refuses a non-synthetic deployment configuration. No actual emails are sent to any vendor, no regulatory breaches are declared, no risk acceptance is approved and no CAP is automatically marked complete.

## Outstanding production gates (all open)

1. Regulatory legal sources must be versioned and exact provisions reviewed; EBA/PRA/FCA/US locators presently require paragraph-level completion and applicability analysis.
2. Validate model assumptions, criticality, risk appetite and control evidence against bank-approved policy; calibration and model risk validation are required.
3. Evaluate LLM extraction on a **separate blind benchmark**, including paraphrases, benign negative examples, contradictory documents, prompt injection and OCR errors. Phase 2's rule score of 100% on matching templates is not real-world accuracy.
4. Implement formal reviewer approvals, separation of duties, evidence closure, exception and risk acceptance workflows using authenticated identities.
5. Implement production SSO/OIDC, scoped authorisation, private network, encryption-at-rest, KMS-backed signing, central secrets, WORM audit retention, tamper monitoring and key rotation.
6. Complete infrastructure penetration testing, supply-chain dependency review, DLP, data processing impact assessment, retention schedule, cross-border data transfer review and operational resilience test.
7. Real document ingestion demands hardened PDF/OCR parsers, malware scanning, strict isolation, content-type verification, vendor-identity matching before ingestion, case-level access controls and data quality exception queues.

## File map
- `security.py`: synthetic-only policy, document integrity checks, size limits and readiness report.
- `release_pipeline.py`: end-to-end batch orchestration with isolated staging and no LLM mode.
- `audit_ledger.py`: HMAC-chained machine telemetry demo.
- `phase2_extract.py` through `phase6_reporting.py`: baseline six-phase pipeline. Original outputs are included for reproducibility, not asserted as verified banking decisions.
- `phase6_dashboard.py`: modified version with default-deny view gate.
- `test_*.py`: integration, negative cases and validation tests.
- `.github/workflows/quality-gates.yml`: CI testing, dependency audit and simple forbidden key-file check. GitHub branch protection, CodeQL and dedicated secret scanning should be configured separately.

## Why this design
Maintain explainable calculations, source evidence and regulatory candidates as **separate** data products. Never make an LLM the arbiter of risk scoring or regulatory breach. Make release snapshots traceable rather than overwriting assessment history. Treat real legal scope, approvals and infrastructure security as explicit deployment blockers instead of hiding them behind a dashboard.
