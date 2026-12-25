"""Comprehensive offline test suite for CertAirlock-100 (SC-081v3, PKI, K8s, TF, ACME, MCP, Billing)."""

from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
FOUNDRY = ROOT.parent
for p in (FOUNDRY / "gp_agent_chassis" / "src", ROOT / "src"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from cert_airlock_100 import (  # noqa: E402
    audit_acme_timer,
    audit_bimi_svg,
    audit_ct_log_records,
    audit_k8s_yaml,
    audit_path,
    audit_terraform_hcl,
    evaluate_validity_against_schedule,
    parse_jks_certificates,
    parse_pkcs12_certificates,
    verify_chain_and_hostname,
)
from cert_airlock_100.cli import main as cli_main  # noqa: E402
from cert_airlock_100.mcp_server import server as mcp_server  # noqa: E402
from cert_airlock_100.x509_audit import BIMI_VMC_EKU_OID, JKS_MAGIC  # noqa: E402
from gp_agent_chassis import METER_CHECKOUT_URL, METER_EVENT, METER_ID, OUTPUT, UNIVERSAL_KEY_BENEFIT_ID, VERSION, AgentAssistedCheckout  # noqa: E402


def _make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _make_cert(
    *,
    cn: str,
    days: int = 90,
    issuer_cert: x509.Certificate | None = None,
    issuer_key=None,
    is_ca: bool = False,
    sans: list[str] | None = None,
    eku_oids: list[x509.ObjectIdentifier] | None = None,
):
    key = _make_key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = issuer_cert.subject if issuer_cert is not None else subject
    signer = issuer_key if issuer_key is not None else key
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False
        )
    if eku_oids:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku_oids), critical=False)
    cert = builder.sign(signer, hashes.SHA256())
    return key, cert


def _build_synthetic_jks(cert_der: bytes, *, alias: str = "prod-tls") -> bytes:
    alias_b = alias.encode("utf-8")
    cert_type_b = b"X.509"
    return (
        struct.pack(">III", JKS_MAGIC, 2, 1)
        + struct.pack(">I", 2)  # trusted cert entry
        + struct.pack(">H", len(alias_b))
        + alias_b
        + struct.pack(">q", 1700000000000)
        + struct.pack(">H", len(cert_type_b))
        + cert_type_b
        + struct.pack(">I", len(cert_der))
        + cert_der
    )


def test_sc081v3_schedule_and_validity_math() -> None:
    f_199 = evaluate_validity_against_schedule(199, target_phase="phase_2_100d", dcv_reuse_days=120)
    ids_199 = {f["rule_id"] for f in f_199}
    assert "SC081_VALIDITY_EXCEEDS_TARGET_PHASE" in ids_199
    assert "SC081_VALIDITY_EXCEEDS_47D_ROADMAP" in ids_199
    assert "SC081_DCV_REUSE_EXCEEDS_TARGET_PHASE" in ids_199
    assert "SC081_DCV_REUSE_EXCEEDS_10D_CLIFF" in ids_199

    f_99 = evaluate_validity_against_schedule(99, target_phase="phase_2_100d", dcv_reuse_days=9)
    assert not any(f["severity"] == "error" for f in f_99)
    assert any(f["rule_id"] == "SC081_VALIDITY_EXCEEDS_47D_ROADMAP" for f in f_99)

    f_100 = evaluate_validity_against_schedule(100, target_phase="phase_2_100d")
    assert any(f["rule_id"] == "SC081_VALIDITY_NO_CA_BUFFER" for f in f_100)

    f_47 = evaluate_validity_against_schedule(46, target_phase="phase_3_47d", dcv_reuse_days=10)
    assert f_47 == []


def test_chain_hostname_pkcs12_jks_and_zero_key_export() -> None:
    ca_key, ca_cert = _make_cert(cn="Test Root CA", days=3650, is_ca=True)
    leaf_key, leaf_cert = _make_cert(
        cn="*.example.com",
        days=95,
        issuer_cert=ca_cert,
        issuer_key=ca_key,
        sans=["*.example.com", "example.com"],
    )
    chain_pem = (
        leaf_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        + ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    )
    ok = verify_chain_and_hostname(chain_pem, hostname="api.example.com", as_of="2026-12-15")
    assert ok["valid"] is True and ok["hostname_matched"] is True

    bad_host = verify_chain_and_hostname(chain_pem, hostname="a.b.example.com", as_of="2026-12-15")
    assert bad_host["valid"] is False and bad_host["hostname_matched"] is False

    pfx_bytes = pkcs12.serialize_key_and_certificates(
        b"leaf",
        leaf_key,
        leaf_cert,
        [ca_cert],
        serialization.NoEncryption(),
    )
    pfx_out = parse_pkcs12_certificates(pfx_bytes)
    assert pfx_out["has_private_key"] is True
    assert pfx_out["private_key_exported"] is False
    assert len(pfx_out["certificates"]) == 2
    assert "PRIVATE KEY" not in repr(pfx_out)

    jks_bytes = _build_synthetic_jks(leaf_cert.public_bytes(serialization.Encoding.DER))
    jks_out = parse_jks_certificates(jks_bytes)
    assert jks_out["private_key_exported"] is False
    assert len(jks_out["certificates"]) == 1
    assert jks_out["entries"][0]["alias"] == "prod-tls"


def test_bimi_tiny_ps_svg_and_vmc_oid() -> None:
    good_svg = '<svg xmlns="http://www.w3.org/2000/svg" baseProfile="tiny-ps" version="1.2" viewBox="0 0 100 100"><circle cx="50" cy="50" r="40"/></svg>'
    _, vmc_cert = _make_cert(cn="bimi.example.com", days=90, eku_oids=[BIMI_VMC_EKU_OID])
    _, non_vmc = _make_cert(cn="plain.example.com", days=90)
    ok = audit_bimi_svg(good_svg, vmc_pem=vmc_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"))
    assert ok["svg_valid"] is True and ok["vmc_oid_present"] is True

    bad_svg = '<svg baseProfile="full"><script>alert(1)</script><image href="https://evil.example/x.png"/></svg>'
    bad = audit_bimi_svg(bad_svg, vmc_pem=non_vmc.public_bytes(serialization.Encoding.PEM).decode("ascii"))
    ids = {f["rule_id"] for f in bad["findings"]}
    assert {"BIMI_SVG_BASE_PROFILE", "BIMI_SVG_VERSION", "BIMI_SVG_FORBIDDEN_ELEMENT", "BIMI_SVG_EXTERNAL_REF", "BIMI_VMC_MISSING_OID"}.issubset(ids)


def test_k8s_terraform_acme_and_ct_log_auditors() -> None:
    k8s_yaml = """
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: legacy-api
spec:
  duration: 2880h
  renewBefore: 120h
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop-ingress
spec:
  tls:
    - hosts: [shop.example.com]
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: broken-acme
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
"""
    k8s_ids = {f["rule_id"] for f in audit_k8s_yaml(k8s_yaml)}
    assert {
        "SC081_K8S_DURATION_EXCEEDS_100D",
        "SC081_K8S_RENEW_BEFORE_TOO_LATE",
        "SC081_INGRESS_NO_AUTO_ISSUER",
        "SC081_K8S_ACME_SOLVER_MISSING",
    }.issubset(k8s_ids)

    tf_hcl = '''
resource "acme_certificate" "edge" {
  common_name = "edge.example.com"
  min_days_remaining = 7
  certificate_p12_password = "hardcoded-demo-password"
}
resource "aws_acm_certificate" "web" {
  domain_name = "web.example.com"
  validation_method = "EMAIL"
}
resource "tls_self_signed_cert" "internal" {
  validity_period_hours = 8760
}
'''
    tf_ids = {f["rule_id"] for f in audit_terraform_hcl(tf_hcl)}
    assert {
        "SC081_TF_ACME_NO_CHALLENGE",
        "SC081_TF_ACME_LOW_RENEW_WINDOW",
        "SC081_TF_HARDCODED_PFX_PASSWORD",
        "SC081_TF_ACM_MANUAL_EMAIL_DCV",
        "SC081_TF_VALIDITY_EXCEEDS_100D",
    }.issubset(tf_ids)

    acme_cfg = """
authenticator = manual
renew_before_expiry = 5 days
OnCalendar=monthly
0 3 1 * * /usr/bin/certbot renew --quiet
"""
    acme_ids = {f["rule_id"] for f in audit_acme_timer(acme_cfg)}
    assert {
        "SC081_ACME_MANUAL_AUTHENTICATOR",
        "SC081_ACME_RENEW_BEFORE_TOO_LOW",
        "SC081_SYSTEMD_TIMER_TOO_SLOW",
        "SC081_CRON_TOO_INFREQUENT",
    }.issubset(acme_ids)

    ct_res = audit_ct_log_records(
        [{"common_name": "old.example.com", "not_before": "2026-01-01", "not_after": "2026-07-19", "dcv_reuse_days": 150}],
        as_of="2026-12-15",
    )
    assert ct_res["error_count"] >= 2


def test_cli_directory_audit_sarif_and_json_out(tmp_path: Path) -> None:
    _, cert_200 = _make_cert(cn="legacy.example.com", days=199)
    (tmp_path / "legacy.pem").write_bytes(cert_200.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "ingress.yaml").write_text(
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\nspec:\n  tls:\n    - hosts: [a.com]\n",
        encoding="utf-8",
    )
    sarif_file = tmp_path / "out.sarif"
    json_file = tmp_path / "out.json"
    code = cli_main(
        [
            "audit",
            str(tmp_path),
            "--as-of",
            "2026-12-15",
            "--sarif-out",
            str(sarif_file),
            "--json-out",
            str(json_file),
        ]
    )
    assert code == 2
    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 2
    report = json.loads(json_file.read_text(encoding="utf-8"))
    assert report["error_count"] >= 2
    assert "PRIVATE KEY" not in json_file.read_text(encoding="utf-8")


def test_mcp_2026_07_28_stdio_http_and_checkout(monkeypatch) -> None:
    _, cert_90 = _make_cert(cn="ok.example.com", days=90)
    pem_90 = cert_90.public_bytes(serialization.Encoding.PEM).decode("ascii")
    gate_offline = AgentAssistedCheckout(mcp_server.product)

    free_res = mcp_server.call("cert_parse_pem", {"pem_text": pem_90, "as_of": "2026-12-15"}, gate=gate_offline)
    Draft202012Validator(OUTPUT).validate(free_res)
    assert free_res["status"] == "ok" and free_res["data"]["certificates_found"] == 1

    paid_res = mcp_server.call(
        "cert_export_sarif_and_inventory",
        {"artifacts": [{"kind": "pem", "path": "ok.pem", "content": pem_90}]},
        gate=gate_offline,
    )
    Draft202012Validator(OUTPUT).validate(paid_res)
    assert paid_res["status"] == "upgrade_required"
    assert paid_res["hitl_polar_one_time_url"] == "https://buy.polar.sh/polar_cl_KQGTQ8JO2nPjREZ4B990bMPeLZgVdDIQl71243HQw10"
    assert paid_res["offer"]["team_checkout"] == "https://buy.polar.sh/polar_cl_A67FKIdvXK4HuZzjXoPMh9JAQpLzQ1FqSPe1F0Q1zAr"
    assert paid_res["offer"]["org_checkout"] == "https://buy.polar.sh/polar_cl_dt2ivAiXeC2ndbyvtEeDFA1QZSDxvAbT3Zy3m1nqAak"
    assert paid_res["hitl_polar_meter_credits_url"] == METER_CHECKOUT_URL

    # Polar meter credit unlock
    events_seen = []
    monkeypatch.delenv("GP_METER_BENEFIT_ID", raising=False)
    monkeypatch.setenv("GP_POLAR_ACCESS_TOKEN", "synthetic")
    monkeypatch.setenv("GODPARTICLE_API_KEY", "GPAPI_synthetic")

    def fake_send(url, body, headers=None):
        if url.endswith("/validate"):
            assert body["benefit_id"] == UNIVERSAL_KEY_BENEFIT_ID
            return {"data": {"status": "granted", "benefit_id": UNIVERSAL_KEY_BENEFIT_ID, "customer_id": "cust_1"}}
        if url.endswith("/customers/cust_1/state"):
            assert body is None
            return {"http_status": 200, "data": {"active_meters": [{"meter_id": METER_ID, "balance": 10}]}}
        events_seen.append(body["events"][0])
        return {"data": {"inserted": 1}}

    gate_meter = AgentAssistedCheckout(mcp_server.product, online=True, send=fake_send)
    unlocked = mcp_server.call(
        "cert_export_sarif_and_inventory",
        {"artifacts": [{"kind": "pem", "path": "ok.pem", "content": pem_90}]},
        gate=gate_meter,
    )
    assert unlocked["status"] == "ok"
    assert unlocked["data"]["sarif"]["version"] == "2.1.0"
    assert len(events_seen) == 1
    assert events_seen[0]["name"] == METER_EVENT == "mcp_tool_call"
    assert isinstance(events_seen[0]["metadata"]["units"], int) and events_seen[0]["metadata"]["units"] == 1

    # Stateless HTTP MCP 2026-07-28 + header mismatch check
    with mcp_server.http(("127.0.0.1", 0), AgentAssistedCheckout(mcp_server.product, remote=True)) as httpd:
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            def post(body, extra=None):
                conn = HTTPConnection(*httpd.server_address, timeout=3)
                conn.request("POST", "/mcp", json.dumps(body), {"Content-Type": "application/json", **(extra or {})})
                res = conn.getresponse()
                return res.status, json.loads(res.read())

            st, d_body = post(
                {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
                {"MCP-Protocol-Version": VERSION, "Mcp-Method": "server/discover"},
            )
            assert st == 200 and d_body["result"]["supportedVersions"] == [VERSION]
            st_bad, bad_body = post(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"Mcp-Method": "wrong"},
            )
            assert st_bad == 400 and bad_body["error"]["code"] == -32020
        finally:
            httpd.shutdown()
            t.join()

    # Subprocess stdio check
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(FOUNDRY / "gp_agent_chassis/src"), str(ROOT / "src")]))
    proc = subprocess.run(
        [sys.executable, "-c", "import cert_airlock_100.mcp_server as m; m.main()"],
        input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) + "\n",
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
        check=True,
    )
    listed = json.loads(proc.stdout.strip())
    assert len(listed["result"]["tools"]) == 9


def test_tools_json_matches_live_tools_list() -> None:
    tools = mcp_server.rpc(
        {"method": "tools/list", "id": 1, "jsonrpc": "2.0"},
        AgentAssistedCheckout(mcp_server.product),
    )["result"]["tools"]
    snapshot = json.loads((ROOT / "tools.json").read_text(encoding="utf-8"))
    assert snapshot == {"tools": tools}
    assert len(tools) == 9
    compact_bytes = len(json.dumps(snapshot, separators=(",", ":")).encode("utf-8"))
    assert (compact_bytes + 2) // 3 <= 4000


def test_bimi_svg_blocks_xxe_entities() -> None:
    xxe_svg = '<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY xxe "boom">]><svg baseProfile="tiny-ps" version="1.2">&xxe;</svg>'
    res = audit_bimi_svg(xxe_svg)
    assert res["svg_valid"] is False
    assert res["findings"][0]["rule_id"] == "BIMI_SVG_MALFORMED"
