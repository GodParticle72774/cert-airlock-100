# CertAirlock-100 (`L2S-01`)

Offline, zero-egress X.509, `.PFX`/`.P12`/`.JKS`, Kubernetes `cert-manager`/Ingress, Terraform, ACME timer, CT-log snapshot, and BIMI Tiny-PS SVG/VMC auditor built on `gp_agent_chassis` for the **CA/B Forum Ballot SC-081v3** validity reduction cliff (**March 15, 2027: 100-day TLS validity**, **March 15, 2029: 47-day validity & 10-day DCV reuse**).

Private keys inside `.pfx`/`.p12`/`.jks` containers are **never exported or retained**.

## Four Agent + HITL Distribution Surfaces

1. **Python CLI + MCP `2026-07-28` Server (`stdio` + stateless HTTP)**
   - `cert-airlock-100 --list`
   - `cert-airlock-100 --transport stdio`
   - `cert-airlock-100 --transport http --port 8000`
   - `cert-airlock-cli audit <path> --target-phase phase_2_100d --sarif-out report.sarif --json-out report.json`
2. **GitHub Action (`action.yml`)** — Composite SARIF v2.1.0 CI gate (description `< 125` chars).
3. **VS Code / Open VSX VSIX (`vscode/cert-airlock-100-1.0.0.vsix`)** — Registers `contributes.mcpServerDefinitionProviders` with `<GalleryFlags>Public</GalleryFlags>` for Copilot Agent Mode, Cursor, Windsurf, and Antigravity.
4. **Apify Server Actor PPE (`.actor/actor.json` + `openapi.json`)** — Standby Server Actor with `webServerMcpPath: "/mcp"` and `webServerSchema: "../openapi.json"`.

## Permissive Dependencies Only

- `gp-agent-chassis` (MIT)
- `cryptography` (Apache-2.0 OR BSD-3-Clause)
- `truststore` (MIT — **zero `certifi` / zero MPL-2.0**)
- `defusedxml` (PSF-2.0)

## Disclaimer

> **Not Legal, Tax, Accounting, or Medical Advice.** This software is a deterministic technical validation, formatting, and public-reference lookup utility provided strictly "as is" for informational and internal engineering workflows. It is **not** a substitute for the advice of a licensed attorney, Certified Public Accountant (CPA), Enrolled Agent (EA), or licensed healthcare professional (Tex. Gov't Code § 81.101(c)). It does **not** prepare, sign, or electronically submit tax returns, legal filings, or insurance claims, and does **not** issue CPA audit, review, or attestation opinions. Verify all outputs against current official federal and state agency publications prior to reliance or filing.

<!-- mcp-name: io.github.GodParticle72774/cert-airlock-100 -->

## Tool reference

- `cert_parse_pem` · Parse PEM X.509 certificate(s) and check SC-081v3 validity/expiry offline. (Free)
- `cert_validity_policy` · Evaluate validity and DCV reuse days against the CA/B Forum SC-081v3 schedule (200d/100d/47d). (Free)
- `cert_chain_and_hostname` · Verify leaf-to-root X.509 signature chain, expiry, and RFC 6125 SAN hostname match. (Free)
- `cert_audit_k8s_and_terraform` · Audit Kubernetes cert-manager/Ingress YAML and Terraform HCL against the 100d/47d cliff. (Free)
- `cert_audit_acme_timers` · Audit cron schedules, systemd timers, and certbot renewal configs for SC-081v3 automation. (Free)
- `cert_audit_ct_log_snapshot` · Audit offline CT-log JSON snapshots (max 3 preview records) against SC-081v3. (Free)
- `cert_audit_bimi_svg` · Validate BIMI Tiny-PS SVG compliance and optional VMC X.509 EKU OID 1.3.6.1.5.5.7.3.31. (Free)
- `cert_audit_fleet_batch` · Batch-audit inline PEM/PFX/JKS/K8s/Terraform/ACME artifacts (private keys discarded locally). (Paid)
- `cert_export_sarif_and_inventory` · Export SARIF v2.1.0, CSV certificate inventory, and renewal calendar from inline artifacts. (Paid)
