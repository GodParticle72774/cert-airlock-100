"""Deterministic auditors for K8s cert-manager/Ingress YAML, Terraform HCL, ACME timers, and CT logs."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl

from cryptography import x509

from .schedule import SC081_PHASES, evaluate_validity_against_schedule, get_phase, parse_as_of_utc
from .x509_audit import inspect_certificate

DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([hdm])\s*$", re.IGNORECASE)
CRON_LINE_RE = re.compile(r"^\s*([0-9*/,-]+)\s+([0-9*/,-]+)\s+([0-9*/,-]+)\s+([0-9*/,-]+)\s+([0-9*/,-]+)\s+(.+)$")


def parse_duration_hours(raw_value: str) -> float | None:
    """Parse Kubernetes/cert-manager duration strings like '2160h', '90d', or Go composite durations."""
    text = str(raw_value).strip().strip('"').strip("'")
    if not text:
        return None
    m = DURATION_RE.match(text)
    if m:
        num = float(m.group(1))
        unit = m.group(2).lower()
        if unit == "h":
            return num
        if unit == "d":
            return num * 24.0
        if unit == "m":
            return num / 60.0
    parts = re.findall(r"(\d+(?:\.\d+)?)([hdms])", text.lower())
    if not parts:
        return None
    total_hours = 0.0
    for val, unit in parts:
        fval = float(val)
        if unit == "h":
            total_hours += fval
        elif unit == "d":
            total_hours += fval * 24.0
        elif unit == "m":
            total_hours += fval / 60.0
        elif unit == "s":
            total_hours += fval / 3600.0
    return total_hours


def audit_k8s_yaml(
    yaml_text: str,
    *,
    path: str = "manifest.yaml",
    target_phase: str = "phase_2_100d",
) -> list[dict[str, object]]:
    """Audit multi-document Kubernetes YAML for cert-manager Certificate, Issuer, and Ingress TLS issues."""
    phase = get_phase(target_phase)
    phase_47 = SC081_PHASES["phase_3_47d"]
    findings: list[dict[str, object]] = []
    docs = re.split(r"^---\s*$", yaml_text, flags=re.MULTILINE)

    for idx, doc in enumerate(docs):
        if not doc.strip():
            continue
        kind_m = re.search(r"^\s*kind:\s*['\"]?([A-Za-z0-9]+)['\"]?\s*$", doc, flags=re.MULTILINE)
        api_m = re.search(r"^\s*apiVersion:\s*['\"]?([^\s'\"]+)['\"]?\s*$", doc, flags=re.MULTILINE)
        name_m = re.search(r"^\s*name:\s*['\"]?([^\s'\"]+)['\"]?\s*$", doc, flags=re.MULTILINE)
        kind = kind_m.group(1) if kind_m else ""
        api_ver = api_m.group(1) if api_m else ""
        res_name = name_m.group(1) if name_m else f"doc[{idx}]"
        ref = f"{path}:{kind}/{res_name}"

        if kind == "Certificate" and "cert-manager.io" in api_ver:
            dur_m = re.search(r"^\s*duration:\s*['\"]?([^\s'\"#]+)['\"]?", doc, flags=re.MULTILINE)
            rb_m = re.search(r"^\s*renewBefore:\s*['\"]?([^\s'\"#]+)['\"]?", doc, flags=re.MULTILINE)
            dur_h = parse_duration_hours(dur_m.group(1)) if dur_m else 2160.0
            rb_h = parse_duration_hours(rb_m.group(1)) if rb_m else None
            if dur_h is not None:
                if dur_h > phase.max_duration_hours:
                    findings.append(
                        {
                            "rule_id": "SC081_K8S_DURATION_EXCEEDS_100D",
                            "severity": "error",
                            "path": ref,
                            "message": (
                                f"cert-manager Certificate '{res_name}' duration ({dur_h:.0f}h) exceeds "
                                f"{phase.phase_id} limit ({phase.max_duration_hours}h)."
                            ),
                        }
                    )
                elif dur_h > phase_47.max_duration_hours:
                    findings.append(
                        {
                            "rule_id": "SC081_K8S_DURATION_EXCEEDS_47D",
                            "severity": "warning",
                            "path": ref,
                            "message": (
                                f"cert-manager Certificate '{res_name}' duration ({dur_h:.0f}h) exceeds "
                                f"the 2029 47-day tier roadmap ({phase_47.max_duration_hours}h)."
                            ),
                        }
                    )
                if rb_h is None:
                    findings.append(
                        {
                            "rule_id": "SC081_K8S_RENEW_BEFORE_MISSING",
                            "severity": "warning",
                            "path": ref,
                            "message": f"Certificate '{res_name}' omits spec.renewBefore; set at least 1/3 of duration for safe rotation.",
                        }
                    )
                elif rb_h >= dur_h:
                    findings.append(
                        {
                            "rule_id": "SC081_K8S_RENEW_BEFORE_INVALID",
                            "severity": "error",
                            "path": ref,
                            "message": f"Certificate '{res_name}' renewBefore ({rb_h:.0f}h) must be less than duration ({dur_h:.0f}h).",
                        }
                    )
                elif rb_h < (dur_h / 3.0) or (dur_h >= 720 and rb_h < 240):
                    findings.append(
                        {
                            "rule_id": "SC081_K8S_RENEW_BEFORE_TOO_LATE",
                            "severity": "warning",
                            "path": ref,
                            "message": (
                                f"Certificate '{res_name}' renewBefore ({rb_h:.0f}h) leaves insufficient headroom "
                                f"for short-lived SC-081v3 certs (duration {dur_h:.0f}h)."
                            ),
                        }
                    )

        elif kind in ("Issuer", "ClusterIssuer") and "cert-manager.io" in api_ver:
            if "acme:" in doc and not re.search(r"\b(?:http01|dns01)\s*:", doc):
                findings.append(
                    {
                        "rule_id": "SC081_K8S_ACME_SOLVER_MISSING",
                        "severity": "error",
                        "path": ref,
                        "message": f"{kind} '{res_name}' configures ACME without automated http01/dns01 solvers.",
                    }
                )

        elif kind == "Ingress" and re.search(r"^\s*tls\s*:", doc, flags=re.MULTILINE):
            has_issuer = bool(re.search(r"cert-manager\.io/(?:cluster-)?issuer\s*:", doc))
            if not has_issuer:
                findings.append(
                    {
                        "rule_id": "SC081_INGRESS_NO_AUTO_ISSUER",
                        "severity": "error",
                        "path": ref,
                        "message": (
                            f"TLS Ingress '{res_name}' lacks cert-manager.io/cluster-issuer or "
                            f"cert-manager.io/issuer annotation for automated SC-081v3 rotation."
                        ),
                    }
                )

    return findings


def audit_terraform_hcl(
    hcl_text: str,
    *,
    path: str = "main.tf",
    target_phase: str = "phase_2_100d",
) -> list[dict[str, object]]:
    """Audit Terraform HCL for ACME, AWS ACM, and TLS certificate resources against SC-081v3."""
    phase = get_phase(target_phase)
    findings: list[dict[str, object]] = []
    block_re = re.compile(
        r'resource\s+"(acme_certificate|tls_self_signed_cert|aws_acm_certificate)"\s+"([^"]+)"\s*\{',
        re.MULTILINE,
    )

    for match in block_re.finditer(hcl_text):
        res_type = match.group(1)
        res_name = match.group(2)
        start = match.end()
        depth = 1
        pos = start
        while pos < len(hcl_text) and depth > 0:
            ch = hcl_text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            pos += 1
        body = hcl_text[start : pos - 1]
        ref = f"{path}:{res_type}.{res_name}"

        if res_type == "acme_certificate":
            if "dns_challenge" not in body and "http_challenge" not in body:
                findings.append(
                    {
                        "rule_id": "SC081_TF_ACME_NO_CHALLENGE",
                        "severity": "error",
                        "path": ref,
                        "message": f"{res_type}.{res_name} lacks automated dns_challenge or http_challenge block.",
                    }
                )
            md_m = re.search(r"min_days_remaining\s*=\s*(\d+)", body)
            if md_m and int(md_m.group(1)) < 15:
                findings.append(
                    {
                        "rule_id": "SC081_TF_ACME_LOW_RENEW_WINDOW",
                        "severity": "warning",
                        "path": ref,
                        "message": f"{res_type}.{res_name} min_days_remaining={md_m.group(1)} is tight for 100d/47d cert churn.",
                    }
                )
            if re.search(r'certificate_p12_password\s*=\s*"[^"]+"', body):
                findings.append(
                    {
                        "rule_id": "SC081_TF_HARDCODED_PFX_PASSWORD",
                        "severity": "error",
                        "path": ref,
                        "message": f"{res_type}.{res_name} hardcodes certificate_p12_password in HCL.",
                    }
                )

        elif res_type == "tls_self_signed_cert":
            vh_m = re.search(r"validity_period_hours\s*=\s*(\d+)", body)
            if vh_m and int(vh_m.group(1)) > phase.max_duration_hours:
                findings.append(
                    {
                        "rule_id": "SC081_TF_VALIDITY_EXCEEDS_100D",
                        "severity": "error",
                        "path": ref,
                        "message": (
                            f"{res_type}.{res_name} validity_period_hours ({vh_m.group(1)}h) exceeds "
                            f"{phase.phase_id} limit ({phase.max_duration_hours}h)."
                        ),
                    }
                )

        elif res_type == "aws_acm_certificate":
            vm_m = re.search(r'validation_method\s*=\s*"([A-Z]+)"', body)
            if vm_m and vm_m.group(1) == "EMAIL":
                findings.append(
                    {
                        "rule_id": "SC081_TF_ACM_MANUAL_EMAIL_DCV",
                        "severity": "error",
                        "path": ref,
                        "message": (
                            f"{res_type}.{res_name} uses manual EMAIL validation; migrate to DNS for "
                            f"automated SC-081v3 10-day DCV reuse compliance."
                        ),
                    }
                )

    return findings


def audit_acme_timer(
    config_text: str,
    *,
    path: str = "renewal.conf",
    target_phase: str = "phase_2_100d",
) -> list[dict[str, object]]:
    """Audit cron schedules, systemd .timer units, and certbot renewal configs for short-lived cert readiness."""
    _ = get_phase(target_phase)
    findings: list[dict[str, object]] = []

    # Certbot renewal config
    auth_m = re.search(r"^\s*authenticator\s*=\s*([^\s#]+)", config_text, flags=re.MULTILINE | re.IGNORECASE)
    if auth_m and auth_m.group(1).lower() == "manual":
        findings.append(
            {
                "rule_id": "SC081_ACME_MANUAL_AUTHENTICATOR",
                "severity": "error",
                "path": path,
                "message": "Certbot authenticator=manual cannot satisfy 100-day TLS / 10-day DCV automation cliffs.",
            }
        )
    rbe_m = re.search(r"^\s*renew_before_expiry\s*=\s*(\d+)\s*days?", config_text, flags=re.MULTILINE | re.IGNORECASE)
    if rbe_m and int(rbe_m.group(1)) < 14:
        findings.append(
            {
                "rule_id": "SC081_ACME_RENEW_BEFORE_TOO_LOW",
                "severity": "warning",
                "path": path,
                "message": f"Certbot renew_before_expiry ({rbe_m.group(1)} days) is below 14-day safety window.",
            }
        )

    # Systemd .timer units
    for key in ("OnCalendar", "OnUnitActiveSec"):
        m = re.search(rf"^\s*{key}\s*=\s*(.+)$", config_text, flags=re.MULTILINE)
        if m:
            val = m.group(1).strip().lower()
            if val in ("monthly", "quarterly", "yearly", "annually"):
                findings.append(
                    {
                        "rule_id": "SC081_SYSTEMD_TIMER_TOO_SLOW",
                        "severity": "error",
                        "path": path,
                        "message": f"systemd {key}={val} runs too infrequently for SC-081v3 100d/47d renewal cycles.",
                    }
                )
            else:
                hours = parse_duration_hours(val)
                if hours is not None and hours > 168:
                    findings.append(
                        {
                            "rule_id": "SC081_SYSTEMD_TIMER_TOO_SLOW",
                            "severity": "error",
                            "path": path,
                            "message": f"systemd {key}={val} ({hours:.0f}h) exceeds 7-day maximum polling interval.",
                        }
                    )

    # Cron lines mentioning certbot / acme / dehydrated / lego
    for line in config_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(("@monthly", "@yearly", "@annually")):
            if re.search(r"certbot|acme|dehydrated|lego|ssl|tls", stripped, flags=re.IGNORECASE):
                findings.append(
                    {
                        "rule_id": "SC081_CRON_TOO_INFREQUENT",
                        "severity": "error",
                        "path": path,
                        "message": f"ACME cron schedule '{stripped.split()[0]}' is too infrequent; run daily or twice-daily.",
                    }
                )
            continue
        cm = CRON_LINE_RE.match(stripped)
        if cm:
            _min, _hr, dom, mon, dow, cmd = cm.groups()
            if re.search(r"certbot|acme|dehydrated|lego|ssl|tls", cmd, flags=re.IGNORECASE):
                if dom != "*" or mon != "*" or dow not in ("*", "0-6", "1-7"):
                    findings.append(
                        {
                            "rule_id": "SC081_CRON_TOO_INFREQUENT",
                            "severity": "error",
                            "path": path,
                            "message": (
                                f"ACME cron schedule ({dom}/{mon}/{dow}) does not run daily; "
                                f"switch to daily/twice-daily renewal checks for SC-081v3."
                            ),
                        }
                    )

    return findings


def audit_ct_log_records(
    records: list[dict[str, object]],
    *,
    as_of: str | None = None,
    target_phase: str = "phase_2_100d",
) -> dict[str, object]:
    """Audit offline Certificate Transparency JSON snapshots (e.g. crt.sh style records) against SC-081v3."""
    ref_time = parse_as_of_utc(as_of)
    findings: list[dict[str, object]] = []
    audited: list[dict[str, object]] = []

    for idx, rec in enumerate(records):
        name = str(rec.get("common_name") or rec.get("name_value") or f"ct[{idx}]")
        nb_raw = str(rec.get("not_before") or "")
        na_raw = str(rec.get("not_after") or "")
        if not nb_raw or not na_raw:
            findings.append(
                {
                    "rule_id": "CT_MISSING_VALIDITY_DATES",
                    "severity": "warning",
                    "path": name,
                    "message": f"CT record '{name}' is missing not_before or not_after timestamp.",
                }
            )
            continue
        nb = parse_as_of_utc(nb_raw)
        na = parse_as_of_utc(na_raw)
        validity_days = (na - nb).total_seconds() / 86400.0
        days_left = (na - ref_time).total_seconds() / 86400.0
        dcv_days = float(rec["dcv_reuse_days"]) if rec.get("dcv_reuse_days") is not None else None
        rec_findings = evaluate_validity_against_schedule(
            validity_days,
            target_phase=target_phase,
            dcv_reuse_days=dcv_days,
            source_path=name,
        )
        if days_left < 0:
            rec_findings.append(
                {
                    "rule_id": "CERT_EXPIRED",
                    "severity": "warning",
                    "path": name,
                    "message": f"CT certificate '{name}' expired {abs(days_left):.1f} days ago.",
                }
            )
        audited.append(
            {
                "name": name,
                "not_before": nb.isoformat(),
                "not_after": na.isoformat(),
                "validity_days": round(validity_days, 2),
                "days_remaining": round(days_left, 2),
                "findings_count": len(rec_findings),
            }
        )
        findings.extend(rec_findings)

    return {
        "records_checked": len(records),
        "records": audited,
        "finding_count": len(findings),
        "error_count": sum(1 for f in findings if f["severity"] == "error"),
        "findings": findings,
    }


def _assert_public_host(host: str) -> None:
    cleaned = host.strip().lower()
    if not cleaned or cleaned in ("localhost", "localhost.localdomain"):
        raise ValueError("Refusing to probe localhost or empty host.")
    for info in socket.getaddrinfo(cleaned, None):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError(f"SSRF guard blocked non-public IP {ip}.")


def probe_tls_endpoint(
    host: str,
    *,
    port: int = 443,
    timeout: float = 5.0,
    target_phase: str = "phase_2_100d",
) -> dict[str, object]:
    """Optional online TLS probe using MIT truststore (zero certifi) with strict SSRF IP blocking."""
    import truststore

    _assert_public_host(host)
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
            if not der:
                raise ValueError("Endpoint returned no peer certificate.")
            cert = x509.load_der_x509_certificate(der)
            return inspect_certificate(cert, target_phase=target_phase, source_path=f"tls://{host}:{port}")
