"""CertAirlock-100: Offline X.509, .PFX/.P12/.JKS & CA/B Forum SC-081v3 TLS Auditor."""

from .cli import audit_path
from .config_audit import (
    audit_acme_timer,
    audit_ct_log_records,
    audit_k8s_yaml,
    audit_terraform_hcl,
)
from .sarif import build_renewal_calendar, certs_to_csv, findings_to_sarif
from .schedule import SC081_PHASES, evaluate_validity_against_schedule, schedule_snapshot
from .x509_audit import (
    audit_bimi_svg,
    hostname_matches_cert,
    inspect_certificate,
    parse_der_certificate,
    parse_jks_certificates,
    parse_pem_certificates,
    parse_pkcs12_certificates,
    verify_chain_and_hostname,
)

__version__ = "1.0.0"

__all__ = [
    "SC081_PHASES",
    "__version__",
    "audit_acme_timer",
    "audit_bimi_svg",
    "audit_ct_log_records",
    "audit_k8s_yaml",
    "audit_path",
    "audit_terraform_hcl",
    "build_renewal_calendar",
    "certs_to_csv",
    "evaluate_validity_against_schedule",
    "findings_to_sarif",
    "hostname_matches_cert",
    "inspect_certificate",
    "parse_der_certificate",
    "parse_jks_certificates",
    "parse_pem_certificates",
    "parse_pkcs12_certificates",
    "schedule_snapshot",
    "verify_chain_and_hostname",
]
