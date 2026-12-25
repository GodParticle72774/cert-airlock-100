"""MCP 2026-07-28 Server for CertAirlock-100 built strictly on gp_agent_chassis."""

from __future__ import annotations

import base64
import os
import sys

from gp_agent_chassis import Product, Server, obj

from . import cli
from .config_audit import (
    audit_acme_timer,
    audit_ct_log_records,
    audit_k8s_yaml,
    audit_terraform_hcl,
)
from .sarif import build_renewal_calendar, certs_to_csv, findings_to_sarif
from .schedule import evaluate_validity_against_schedule, schedule_snapshot
from .x509_audit import (
    audit_bimi_svg,
    inspect_certificate,
    parse_jks_certificates,
    parse_pem_certificates,
    parse_pkcs12_certificates,
    verify_chain_and_hostname,
)

CERT_AIRLOCK_BENEFIT_ID = "223e1df6-2ab0-475e-98c4-b6314369cdfd"
CERT_AIRLOCK_TEAM_BENEFIT_ID = "eeb501e6-fb1c-4ea5-aa3a-8319ca03da9b"
CERT_AIRLOCK_ORG_BENEFIT_ID = "1e0587db-a062-4831-9022-3582ff4f3c84"
CERT_AIRLOCK_CHECKOUT_URL = "https://buy.polar.sh/polar_cl_KQGTQ8JO2nPjREZ4B990bMPeLZgVdDIQl71243HQw10"
CERT_AIRLOCK_TEAM_CHECKOUT_URL = "https://buy.polar.sh/polar_cl_A67FKIdvXK4HuZzjXoPMh9JAQpLzQ1FqSPe1F0Q1zAr"
CERT_AIRLOCK_ORG_CHECKOUT_URL = "https://buy.polar.sh/polar_cl_dt2ivAiXeC2ndbyvtEeDFA1QZSDxvAbT3Zy3m1nqAak"

PRODUCT = Product(
    command="cert-airlock-100",
    package="cert-airlock-100",
    title="CertAirlock-100 SC-081v3 TLS Auditor",
    prefix="CERT_AIRLOCK",
    checkout=os.getenv("CERT_AIRLOCK_CHECKOUT_URL") or CERT_AIRLOCK_CHECKOUT_URL,
    benefit=os.getenv("CERT_AIRLOCK_BENEFIT_ID") or CERT_AIRLOCK_BENEFIT_ID,
    team_checkout=os.getenv("CERT_AIRLOCK_TEAM_CHECKOUT_URL") or CERT_AIRLOCK_TEAM_CHECKOUT_URL,
    org_checkout=os.getenv("CERT_AIRLOCK_ORG_CHECKOUT_URL") or CERT_AIRLOCK_ORG_CHECKOUT_URL,
    team_benefit=os.getenv("CERT_AIRLOCK_TEAM_BENEFIT_ID") or CERT_AIRLOCK_TEAM_BENEFIT_ID,
    org_benefit=os.getenv("CERT_AIRLOCK_ORG_BENEFIT_ID") or CERT_AIRLOCK_ORG_BENEFIT_ID,
    key_prefix="CERT-",
    price_hint_usd=49,
    billing_cycle="one_time",
    free_preview_tool="cert_parse_pem",
    version="1.0.0",
)

server = Server(PRODUCT, stateless_http=True, json_response=True)

_PHASE_ENUM = {"type": "string", "enum": ["baseline", "phase_1_200d", "phase_2_100d", "phase_3_47d"]}
_TEXT = {"type": "string", "minLength": 1, "maxLength": 500_000}
_SHORT = {"type": "string", "maxLength": 256}
_NUM = {"type": "number", "minimum": 0}


def _handle_parse_pem(
    pem_text: str,
    *,
    as_of: str = "",
    target_phase: str = "phase_2_100d",
    dcv_reuse_days: float | None = None,
) -> dict[str, object]:
    certs = parse_pem_certificates(pem_text)
    inspected = [
        inspect_certificate(
            cert,
            as_of=as_of or None,
            target_phase=target_phase,
            dcv_reuse_days=dcv_reuse_days,
            source_path=f"cert[{idx}]",
        )
        for idx, cert in enumerate(certs)
    ]
    return {"certificates_found": len(inspected), "certificates": inspected}


def _handle_validity_policy(
    validity_days: float,
    *,
    target_phase: str = "phase_2_100d",
    dcv_reuse_days: float | None = None,
) -> dict[str, object]:
    findings = evaluate_validity_against_schedule(
        validity_days,
        target_phase=target_phase,
        dcv_reuse_days=dcv_reuse_days,
    )
    return {
        "schedule": schedule_snapshot(),
        "target_phase": target_phase,
        "validity_days": validity_days,
        "dcv_reuse_days": dcv_reuse_days,
        "passed": not any(f["severity"] == "error" for f in findings),
        "findings": findings,
    }


def _handle_chain_and_hostname(
    pem_text: str,
    *,
    hostname: str = "",
    as_of: str = "",
) -> dict[str, object]:
    return verify_chain_and_hostname(pem_text, hostname=hostname or None, as_of=as_of or None)


def _handle_k8s_and_terraform(
    *,
    k8s_yaml: str = "",
    terraform_hcl: str = "",
    target_phase: str = "phase_2_100d",
) -> dict[str, object]:
    findings: list[dict[str, object]] = []
    if k8s_yaml:
        findings.extend(audit_k8s_yaml(k8s_yaml, target_phase=target_phase))
    if terraform_hcl:
        findings.extend(audit_terraform_hcl(terraform_hcl, target_phase=target_phase))
    if not k8s_yaml and not terraform_hcl:
        raise ValueError("Provide k8s_yaml or terraform_hcl.")
    return {
        "target_phase": target_phase,
        "finding_count": len(findings),
        "error_count": sum(1 for f in findings if f["severity"] == "error"),
        "passed": not any(f["severity"] == "error" for f in findings),
        "findings": findings,
    }


def _handle_acme_timers(
    config_text: str,
    *,
    path: str = "renewal.conf",
    target_phase: str = "phase_2_100d",
) -> dict[str, object]:
    findings = audit_acme_timer(config_text, path=path, target_phase=target_phase)
    return {
        "target_phase": target_phase,
        "finding_count": len(findings),
        "passed": not any(f["severity"] == "error" for f in findings),
        "findings": findings,
    }


def _handle_ct_log_snapshot(
    records: list[dict[str, object]],
    *,
    as_of: str = "",
    target_phase: str = "phase_2_100d",
) -> dict[str, object]:
    return audit_ct_log_records(records, as_of=as_of or None, target_phase=target_phase)


def _handle_bimi_svg(svg_text: str, *, vmc_pem: str = "") -> dict[str, object]:
    return audit_bimi_svg(svg_text, vmc_pem=vmc_pem or None)


def _inspect_fleet_entry(
    entry: dict[str, object],
    *,
    as_of: str = "",
    target_phase: str = "phase_2_100d",
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    kind = str(entry.get("kind") or "pem")
    path = str(entry.get("path") or "inline")
    content = str(entry.get("content") or "")
    certs_out: list[dict[str, object]] = []
    findings_out: list[dict[str, object]] = []
    if kind == "pem":
        for cert in parse_pem_certificates(content):
            info = inspect_certificate(cert, as_of=as_of or None, target_phase=target_phase, source_path=path)
            certs_out.append(info)
            findings_out.extend(info["findings"])
    elif kind == "pfx_b64":
        parsed = parse_pkcs12_certificates(
            base64.b64decode(content, validate=True),
            password=str(entry.get("password") or "") or None,
        )
        for cert in parsed["certificates"]:
            info = inspect_certificate(cert, as_of=as_of or None, target_phase=target_phase, source_path=path)
            info["container_has_private_key"] = parsed["has_private_key"]
            info["private_key_exported"] = False
            certs_out.append(info)
            findings_out.extend(info["findings"])
    elif kind == "jks_b64":
        parsed = parse_jks_certificates(base64.b64decode(content, validate=True))
        for cert in parsed["certificates"]:
            info = inspect_certificate(cert, as_of=as_of or None, target_phase=target_phase, source_path=path)
            info["container_has_private_key"] = parsed["has_private_key"]
            info["private_key_exported"] = False
            certs_out.append(info)
            findings_out.extend(info["findings"])
    elif kind == "k8s_yaml":
        findings_out.extend(audit_k8s_yaml(content, path=path, target_phase=target_phase))
    elif kind == "terraform_hcl":
        findings_out.extend(audit_terraform_hcl(content, path=path, target_phase=target_phase))
    elif kind == "acme_timer":
        findings_out.extend(audit_acme_timer(content, path=path, target_phase=target_phase))
    else:
        raise ValueError(f"Unsupported fleet artifact kind '{kind}'.")
    return certs_out, findings_out


def _handle_fleet_batch(
    artifacts: list[dict[str, object]],
    *,
    as_of: str = "",
    target_phase: str = "phase_2_100d",
) -> dict[str, object]:
    certs: list[dict[str, object]] = []
    findings: list[dict[str, object]] = []
    for entry in artifacts:
        c_list, f_list = _inspect_fleet_entry(entry, as_of=as_of, target_phase=target_phase)
        certs.extend(c_list)
        findings.extend(f_list)
    error_count = sum(1 for f in findings if f["severity"] == "error")
    return {
        "target_phase": target_phase,
        "artifacts_checked": len(artifacts),
        "certificates_found": len(certs),
        "error_count": error_count,
        "passed": error_count == 0,
        "certificates": certs,
        "renewal_calendar": build_renewal_calendar(certs, as_of=as_of or None),
        "findings": findings,
    }


def _handle_export_sarif_and_inventory(
    artifacts: list[dict[str, object]],
    *,
    as_of: str = "",
    target_phase: str = "phase_2_100d",
) -> dict[str, object]:
    batch = _handle_fleet_batch(artifacts, as_of=as_of, target_phase=target_phase)
    return {
        "target_phase": target_phase,
        "error_count": batch["error_count"],
        "sarif": findings_to_sarif(batch["findings"]),
        "inventory_csv": certs_to_csv(batch["certificates"]),
        "renewal_calendar": batch["renewal_calendar"],
    }


_ARTIFACT_SCHEMA = obj(
    {
        "kind": {"type": "string", "enum": ["pem", "pfx_b64", "jks_b64", "k8s_yaml", "terraform_hcl", "acme_timer"]},
        "path": _SHORT,
        "content": _TEXT,
        "password": _SHORT,
    },
    ["kind", "content"],
)

server.add(
    "cert_parse_pem",
    _handle_parse_pem,
    description="Parse PEM X.509 certificate(s) and check SC-081v3 validity/expiry offline.",
    schema=obj({"pem_text": _TEXT, "as_of": _SHORT, "target_phase": _PHASE_ENUM, "dcv_reuse_days": _NUM}, ["pem_text"]),
)
server.add(
    "cert_validity_policy",
    _handle_validity_policy,
    description="Evaluate validity and DCV reuse days against the CA/B Forum SC-081v3 schedule (200d/100d/47d).",
    schema=obj({"validity_days": _NUM, "target_phase": _PHASE_ENUM, "dcv_reuse_days": _NUM}, ["validity_days"]),
)
server.add(
    "cert_chain_and_hostname",
    _handle_chain_and_hostname,
    description="Verify leaf-to-root X.509 signature chain, expiry, and RFC 6125 SAN hostname match.",
    schema=obj({"pem_text": _TEXT, "hostname": _SHORT, "as_of": _SHORT}, ["pem_text"]),
)
server.add(
    "cert_audit_k8s_and_terraform",
    _handle_k8s_and_terraform,
    description="Audit Kubernetes cert-manager/Ingress YAML and Terraform HCL against the 100d/47d cliff.",
    schema={**obj({"k8s_yaml": _TEXT, "terraform_hcl": _TEXT, "target_phase": _PHASE_ENUM}), "minProperties": 1},
)
server.add(
    "cert_audit_acme_timers",
    _handle_acme_timers,
    description="Audit cron schedules, systemd timers, and certbot renewal configs for SC-081v3 automation.",
    schema=obj({"config_text": _TEXT, "path": _SHORT, "target_phase": _PHASE_ENUM}, ["config_text"]),
)
server.add(
    "cert_audit_ct_log_snapshot",
    _handle_ct_log_snapshot,
    description="Audit offline CT-log JSON snapshots (max 3 preview records) against SC-081v3.",
    schema=obj(
        {
            "records": {
                "type": "array",
                "minItems": 1,
                "maxItems": 3,
                "items": {
                    "type": "object",
                    "properties": {
                        "common_name": _SHORT,
                        "name_value": _SHORT,
                        "not_before": _SHORT,
                        "not_after": _SHORT,
                        "dcv_reuse_days": _NUM,
                    },
                    "required": ["not_before", "not_after"],
                },
            },
            "as_of": _SHORT,
            "target_phase": _PHASE_ENUM,
        },
        ["records"],
    ),
)
server.add(
    "cert_audit_bimi_svg",
    _handle_bimi_svg,
    description="Validate BIMI Tiny-PS SVG compliance and optional VMC X.509 EKU OID 1.3.6.1.5.5.7.3.31.",
    schema=obj({"svg_text": _TEXT, "vmc_pem": _TEXT}, ["svg_text"]),
)
server.add(
    "cert_audit_fleet_batch",
    _handle_fleet_batch,
    paid=True,
    description="Batch-audit inline PEM/PFX/JKS/K8s/Terraform/ACME artifacts (private keys discarded locally).",
    schema=obj(
        {
            "artifacts": {"type": "array", "minItems": 1, "maxItems": 500, "items": _ARTIFACT_SCHEMA},
            "as_of": _SHORT,
            "target_phase": _PHASE_ENUM,
        },
        ["artifacts"],
    ),
)
server.add(
    "cert_export_sarif_and_inventory",
    _handle_export_sarif_and_inventory,
    paid=True,
    description="Export SARIF v2.1.0, CSV certificate inventory, and renewal calendar from inline artifacts.",
    schema=obj(
        {
            "artifacts": {"type": "array", "minItems": 1, "maxItems": 500, "items": _ARTIFACT_SCHEMA},
            "as_of": _SHORT,
            "target_phase": _PHASE_ENUM,
        },
        ["artifacts"],
    ),
)

for _tool in server.tools.values():
    _tool["outputSchema"] = {
        "type": "object",
        "required": ["status"],
        "properties": {"status": {"type": "string"}, "data": {"type": "object"}},
    }


def main() -> int:
    """Support both CLI audit subcommands and gp_agent_chassis MCP 2026-07-28 server flags."""
    if len(sys.argv) > 1 and sys.argv[1] in ("audit", "schedule", "inspect-cert"):
        return cli.main(sys.argv[1:])
    return server.main()
