"""SARIF v2.1.0, renewal calendar, and CSV inventory exporters for CertAirlock-100."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta

from .schedule import parse_as_of_utc


def findings_to_sarif(
    findings: list[dict[str, object]],
    *,
    tool_version: str = "1.0.0",
) -> dict[str, object]:
    """Convert normalized CertAirlock-100 findings into SARIF v2.1.0 JSON."""
    rules: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []
    for item in findings:
        rule_id = str(item.get("rule_id") or "CERT_AIRLOCK_FINDING")
        severity = str(item.get("severity") or "warning").lower()
        level = "error" if severity == "error" else "warning" if severity == "warning" else "note"
        message = str(item.get("message") or "")
        location = str(item.get("path") or "inline")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": rule_id},
                "fullDescription": {"text": message},
                "defaultConfiguration": {"level": level},
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": location},
                            "region": {"startLine": 1, "startColumn": 1},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CertAirlock-100",
                        "version": tool_version,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def build_renewal_calendar(
    certs: list[dict[str, object]],
    *,
    as_of: str | datetime | None = None,
) -> list[dict[str, object]]:
    """Build deterministic renewal schedule entries (renew at 2/3 of validity period)."""
    ref_time = parse_as_of_utc(as_of)
    events: list[dict[str, object]] = []
    for cert in certs:
        na_raw = str(cert.get("not_after") or "")
        nb_raw = str(cert.get("not_before") or "")
        if not na_raw or not nb_raw:
            continue
        nb = parse_as_of_utc(nb_raw)
        na = parse_as_of_utc(na_raw)
        lifetime = max(timedelta(seconds=0), na - nb)
        renew_at = nb + (lifetime * 2 / 3)
        events.append(
            {
                "source_path": str(cert.get("source_path") or "inline"),
                "subject": str(cert.get("subject") or ""),
                "not_after": na.isoformat(),
                "recommended_renew_at": renew_at.isoformat(),
                "overdue_for_renewal": renew_at <= ref_time,
                "validity_days": cert.get("validity_days"),
            }
        )
    return sorted(events, key=lambda row: row["recommended_renew_at"])


def certs_to_csv(certs: list[dict[str, object]]) -> str:
    """Serialize public certificate inventory metadata (never private keys) as CSV."""
    buf = io.StringIO()
    fields = [
        "source_path",
        "subject",
        "issuer",
        "serial_hex",
        "not_before",
        "not_after",
        "validity_days",
        "days_remaining",
        "algorithm",
        "key_size",
        "finding_count",
    ]
    writer = csv.DictWriter(buf, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for cert in certs:
        pk = cert.get("public_key") or {}
        writer.writerow(
            {
                "source_path": cert.get("source_path", ""),
                "subject": cert.get("subject", ""),
                "issuer": cert.get("issuer", ""),
                "serial_hex": cert.get("serial_hex", ""),
                "not_before": cert.get("not_before", ""),
                "not_after": cert.get("not_after", ""),
                "validity_days": cert.get("validity_days", ""),
                "days_remaining": cert.get("days_remaining", ""),
                "algorithm": pk.get("algorithm", "") if isinstance(pk, dict) else "",
                "key_size": pk.get("key_size", "") if isinstance(pk, dict) else "",
                "finding_count": len(cert.get("findings") or []),
            }
        )
    return buf.getvalue()
