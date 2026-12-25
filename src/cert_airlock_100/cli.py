"""Deterministic offline directory scanner and CLI for CertAirlock-100."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config_audit import (
    audit_acme_timer,
    audit_ct_log_records,
    audit_k8s_yaml,
    audit_terraform_hcl,
)
from .sarif import build_renewal_calendar, findings_to_sarif
from .schedule import schedule_snapshot
from .x509_audit import (
    audit_bimi_svg,
    inspect_certificate,
    parse_der_certificate,
    parse_jks_certificates,
    parse_pem_certificates,
    parse_pkcs12_certificates,
)

SKIP_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", "node_modules", ".venv"})


def audit_path(
    target_path: str | Path,
    *,
    as_of: str | None = None,
    target_phase: str = "phase_2_100d",
    pfx_password: str | None = None,
) -> dict[str, object]:
    """Recursively audit certificates, keystores, K8s YAML, Terraform, ACME timers, BIMI SVG, and CT JSON."""
    root = Path(target_path)
    if not root.exists():
        raise FileNotFoundError(f"Target path not found: {root}")
    files = [root] if root.is_file() else [
        p for p in sorted(root.rglob("*")) if p.is_file() and not any(part in SKIP_DIRS for part in p.parts)
    ]

    certs: list[dict[str, object]] = []
    findings: list[dict[str, object]] = []
    scanned_files = 0

    for fpath in files:
        rel = fpath.name if root.is_file() else fpath.relative_to(root).as_posix()
        suffix = fpath.suffix.lower()
        name_lower = fpath.name.lower()
        try:
            if suffix in (".pem", ".crt", ".cer"):
                text = fpath.read_text(encoding="utf-8", errors="ignore")
                if "BEGIN CERTIFICATE" in text:
                    scanned_files += 1
                    for cert in parse_pem_certificates(text):
                        info = inspect_certificate(cert, as_of=as_of, target_phase=target_phase, source_path=rel)
                        certs.append(info)
                        findings.extend(info["findings"])
            elif suffix == ".der":
                scanned_files += 1
                cert = parse_der_certificate(fpath.read_bytes())
                info = inspect_certificate(cert, as_of=as_of, target_phase=target_phase, source_path=rel)
                certs.append(info)
                findings.extend(info["findings"])
            elif suffix in (".pfx", ".p12"):
                scanned_files += 1
                parsed = parse_pkcs12_certificates(fpath.read_bytes(), password=pfx_password)
                for cert in parsed["certificates"]:
                    info = inspect_certificate(cert, as_of=as_of, target_phase=target_phase, source_path=rel)
                    info["container_has_private_key"] = parsed["has_private_key"]
                    info["private_key_exported"] = False
                    certs.append(info)
                    findings.extend(info["findings"])
            elif suffix == ".jks":
                scanned_files += 1
                parsed = parse_jks_certificates(fpath.read_bytes())
                for cert in parsed["certificates"]:
                    info = inspect_certificate(cert, as_of=as_of, target_phase=target_phase, source_path=rel)
                    info["container_has_private_key"] = parsed["has_private_key"]
                    info["private_key_exported"] = False
                    certs.append(info)
                    findings.extend(info["findings"])
            elif suffix in (".yaml", ".yml"):
                scanned_files += 1
                findings.extend(
                    audit_k8s_yaml(fpath.read_text(encoding="utf-8"), path=rel, target_phase=target_phase)
                )
            elif suffix == ".tf":
                scanned_files += 1
                findings.extend(
                    audit_terraform_hcl(fpath.read_text(encoding="utf-8"), path=rel, target_phase=target_phase)
                )
            elif suffix in (".timer", ".cron", ".conf") or "crontab" in name_lower:
                scanned_files += 1
                findings.extend(
                    audit_acme_timer(fpath.read_text(encoding="utf-8"), path=rel, target_phase=target_phase)
                )
            elif suffix == ".svg":
                scanned_files += 1
                res = audit_bimi_svg(fpath.read_text(encoding="utf-8"))
                findings.extend(res["findings"])
            elif suffix == ".json":
                payload = json.loads(fpath.read_text(encoding="utf-8"))
                if isinstance(payload, list) and payload and isinstance(payload[0], dict) and (
                    "not_after" in payload[0] or "common_name" in payload[0]
                ):
                    scanned_files += 1
                    ct_res = audit_ct_log_records(payload, as_of=as_of, target_phase=target_phase)
                    findings.extend(ct_res["findings"])
        except (ValueError, OSError) as exc:
            findings.append(
                {
                    "rule_id": "CERT_AIRLOCK_PARSE_ERROR",
                    "severity": "warning",
                    "path": rel,
                    "message": f"Skipped unparseable artifact: {exc}",
                }
            )

    error_count = sum(1 for f in findings if f.get("severity") == "error")
    warning_count = sum(1 for f in findings if f.get("severity") == "warning")
    return {
        "target_path": str(root),
        "target_phase": target_phase,
        "files_scanned": scanned_files,
        "certificates_found": len(certs),
        "error_count": error_count,
        "warning_count": warning_count,
        "passed": error_count == 0,
        "certificates": certs,
        "renewal_calendar": build_renewal_calendar(certs, as_of=as_of),
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for CertAirlock-100 offline SC-081v3 audits."""
    parser = argparse.ArgumentParser(prog="cert-airlock-cli", description="CertAirlock-100 SC-081v3 Offline TLS Auditor")
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Audit a file or directory for SC-081v3 compliance")
    p_audit.add_argument("target_path", help="Directory or file to scan")
    p_audit.add_argument("--as-of", default=None, help="ISO date YYYY-MM-DD for deterministic expiry checks")
    p_audit.add_argument("--target-phase", default="phase_2_100d", choices=["baseline", "phase_1_200d", "phase_2_100d", "phase_3_47d"])
    p_audit.add_argument("--pfx-password", default=None, help="Optional password for .pfx/.p12 archives")
    p_audit.add_argument("--sarif-out", default=None, help="Write SARIF v2.1.0 JSON report to path")
    p_audit.add_argument("--json-out", default=None, help="Write structured JSON audit report to path")
    p_audit.add_argument("--no-fail-on-error", action="store_true", help="Exit 0 even when error findings exist")

    sub.add_parser("schedule", help="Print the CA/B Forum Ballot SC-081v3 schedule JSON")

    p_cert = sub.add_parser("inspect-cert", help="Inspect a single PEM/DER/PFX/JKS file")
    p_cert.add_argument("cert_path")
    p_cert.add_argument("--as-of", default=None)
    p_cert.add_argument("--target-phase", default="phase_2_100d")

    args = parser.parse_args(argv)
    if args.command == "schedule":
        print(json.dumps(schedule_snapshot(), indent=2))
        return 0
    if args.command == "inspect-cert":
        report = audit_path(args.cert_path, as_of=args.as_of, target_phase=args.target_phase)
        print(json.dumps(report, indent=2))
        return 0
    report = audit_path(
        args.target_path,
        as_of=args.as_of,
        target_phase=args.target_phase,
        pfx_password=args.pfx_password,
    )
    if args.sarif_out:
        sarif_doc = findings_to_sarif(report["findings"])
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8", newline="\n")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report))
    if report["error_count"] and not args.no_fail_on_error:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
