"""Offline X.509, PKCS#12 (.pfx/.p12), JKS, chain, hostname, and BIMI Tiny-PS SVG auditor."""

from __future__ import annotations

import ipaddress
import re
import struct
from datetime import datetime, timezone
from defusedxml import DefusedXmlException, ElementTree as ET

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID, ObjectIdentifier

from .schedule import evaluate_validity_against_schedule, parse_as_of_utc

BIMI_VMC_EKU_OID = ObjectIdentifier("1.3.6.1.5.5.7.3.31")
SERVER_AUTH_EKU_OID = ObjectIdentifier("1.3.6.1.5.5.7.3.1")
PEM_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)
JKS_MAGIC = 0xFEEDFEED


def parse_pem_certificates(pem_text: str) -> list[x509.Certificate]:
    """Parse one or more PEM-encoded X.509 certificates."""
    blocks = PEM_BLOCK_RE.findall(pem_text)
    if not blocks:
        raise ValueError("No PEM CERTIFICATE blocks found.")
    return [x509.load_pem_x509_certificate(block.encode("ascii")) for block in blocks]


def parse_der_certificate(der_bytes: bytes) -> x509.Certificate:
    """Parse a single DER-encoded X.509 certificate."""
    return x509.load_der_x509_certificate(der_bytes)


def parse_pkcs12_certificates(
    pfx_bytes: bytes,
    *,
    password: str | bytes | None = None,
) -> dict[str, object]:
    """Extract ONLY public certificates from a .pfx/.p12 archive; private key is discarded immediately."""
    pwd_bytes: bytes | None
    if password is None or password == "":
        pwd_bytes = None
    elif isinstance(password, bytes):
        pwd_bytes = password
    else:
        pwd_bytes = password.encode("utf-8")
    private_key, leaf_cert, additional_certs = pkcs12.load_key_and_certificates(pfx_bytes, pwd_bytes)
    has_private_key = private_key is not None
    # Discard private key reference immediately so no key material ever leaves this function.
    del private_key
    certs: list[x509.Certificate] = []
    if leaf_cert is not None:
        certs.append(leaf_cert)
    if additional_certs:
        certs.extend(additional_certs)
    return {
        "has_private_key": has_private_key,
        "private_key_exported": False,
        "certificates": certs,
    }


def parse_jks_certificates(jks_bytes: bytes) -> dict[str, object]:
    """Pure-Python JKS binary keystore parser (magic 0xFEEDFEED) extracting public X.509 certs only."""
    offset = 0
    total = len(jks_bytes)

    def read_bytes(count: int) -> bytes:
        nonlocal offset
        if count < 0 or offset + count > total:
            raise ValueError("Truncated JKS keystore payload.")
        chunk = jks_bytes[offset : offset + count]
        offset += count
        return chunk

    def read_u16() -> int:
        return struct.unpack(">H", read_bytes(2))[0]

    def read_u32() -> int:
        return struct.unpack(">I", read_bytes(4))[0]

    def read_i64() -> int:
        return struct.unpack(">q", read_bytes(8))[0]

    def read_utf() -> str:
        return read_bytes(read_u16()).decode("utf-8", errors="replace")

    magic = read_u32()
    if magic != JKS_MAGIC:
        raise ValueError(f"Invalid JKS magic 0x{magic:08X}; expected 0xFEEDFEED.")
    version = read_u32()
    if version not in (1, 2):
        raise ValueError(f"Unsupported JKS version {version}.")
    entry_count = read_u32()
    certs: list[x509.Certificate] = []
    entries: list[dict[str, object]] = []
    has_private_key = False

    for _ in range(entry_count):
        tag = read_u32()
        alias = read_utf()
        _timestamp = read_i64()
        if tag == 1:
            has_private_key = True
            # Skip encrypted private key blob without attempting decryption or retaining bytes.
            enc_len = read_u32()
            read_bytes(enc_len)
            chain_len = read_u32()
            for _ in range(chain_len):
                cert_type = read_utf() if version == 2 else "X.509"
                raw_cert = read_bytes(read_u32())
                if cert_type.upper() in ("X.509", "X509"):
                    certs.append(x509.load_der_x509_certificate(raw_cert))
            entries.append({"alias": alias, "kind": "private_key_chain", "chain_length": chain_len})
        elif tag == 2:
            cert_type = read_utf() if version == 2 else "X.509"
            raw_cert = read_bytes(read_u32())
            if cert_type.upper() in ("X.509", "X509"):
                certs.append(x509.load_der_x509_certificate(raw_cert))
            entries.append({"alias": alias, "kind": "trusted_cert", "chain_length": 1})
        else:
            raise ValueError(f"Unsupported JKS entry tag {tag}.")

    return {
        "jks_version": version,
        "has_private_key": has_private_key,
        "private_key_exported": False,
        "entries": entries,
        "certificates": certs,
    }


def _cert_not_before_utc(cert: x509.Certificate) -> datetime:
    dt = getattr(cert, "not_valid_before_utc", None)
    if dt is not None:
        return dt
    return cert.not_valid_before.replace(tzinfo=timezone.utc)


def _cert_not_after_utc(cert: x509.Certificate) -> datetime:
    dt = getattr(cert, "not_valid_after_utc", None)
    if dt is not None:
        return dt
    return cert.not_valid_after.replace(tzinfo=timezone.utc)


def _extract_public_key_info(cert: x509.Certificate) -> dict[str, object]:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return {"algorithm": "RSA", "key_size": pub.key_size}
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return {"algorithm": f"EC:{pub.curve.name}", "key_size": pub.key_size}
    if isinstance(pub, dsa.DSAPublicKey):
        return {"algorithm": "DSA", "key_size": pub.key_size}
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return {"algorithm": "Ed25519", "key_size": 256}
    if isinstance(pub, ed448.Ed448PublicKey):
        return {"algorithm": "Ed448", "key_size": 448}
    return {"algorithm": type(pub).__name__, "key_size": None}


def _extract_sans(cert: x509.Certificate) -> dict[str, list[str]]:
    dns_names: list[str] = []
    ip_addrs: list[str] = []
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        dns_names = list(san.get_values_for_type(x509.DNSName))
        ip_addrs = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    return {"dns": dns_names, "ip": ip_addrs}


def _extract_aia_crl(cert: x509.Certificate) -> dict[str, list[str]]:
    ocsp_urls: list[str] = []
    ca_issuer_urls: list[str] = []
    crl_urls: list[str] = []
    try:
        aia = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
        for desc in aia:
            if desc.access_method == AuthorityInformationAccessOID.OCSP:
                ocsp_urls.append(str(desc.access_location.value))
            elif desc.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
                ca_issuer_urls.append(str(desc.access_location.value))
    except x509.ExtensionNotFound:
        pass
    try:
        cdp = cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS).value
        for dp in cdp:
            for gn in dp.full_name or ():
                crl_urls.append(str(gn.value))
    except x509.ExtensionNotFound:
        pass
    return {"ocsp_urls": ocsp_urls, "aia_urls": ca_issuer_urls, "crl_urls": crl_urls}


def _extract_eku_and_ku(cert: x509.Certificate) -> tuple[list[str], list[str], bool, bool]:
    ku_list: list[str] = []
    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        for attr in ("digital_signature", "key_encipherment", "key_cert_sign", "crl_sign", "key_agreement"):
            if getattr(ku, attr, False):
                ku_list.append(attr)
    except x509.ExtensionNotFound:
        pass

    eku_list: list[str] = []
    is_server_auth = False
    is_bimi_vmc = False
    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        for oid in eku:
            eku_list.append(oid.dotted_string)
            if oid == SERVER_AUTH_EKU_OID:
                is_server_auth = True
            if oid == BIMI_VMC_EKU_OID:
                is_bimi_vmc = True
    except x509.ExtensionNotFound:
        pass
    return ku_list, eku_list, is_server_auth, is_bimi_vmc


def inspect_certificate(
    cert: x509.Certificate,
    *,
    as_of: str | datetime | None = None,
    target_phase: str = "phase_2_100d",
    dcv_reuse_days: float | None = None,
    source_path: str = "inline",
) -> dict[str, object]:
    """Inspect a single X.509 certificate and evaluate SC-081v3 compliance."""
    ref_time = parse_as_of_utc(as_of)
    nb = _cert_not_before_utc(cert)
    na = _cert_not_after_utc(cert)
    validity_days = (na - nb).total_seconds() / 86400.0
    days_remaining = (na - ref_time).total_seconds() / 86400.0
    sans = _extract_sans(cert)
    urls = _extract_aia_crl(cert)
    key_info = _extract_public_key_info(cert)
    ku_list, eku_list, is_server_auth, is_bimi_vmc = _extract_eku_and_ku(cert)
    is_ca = False
    try:
        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        is_ca = bool(bc.ca)
    except x509.ExtensionNotFound:
        pass

    sig_hash = cert.signature_hash_algorithm.name.lower() if cert.signature_hash_algorithm else "none"
    findings: list[dict[str, object]] = []
    if days_remaining < 0:
        findings.append(
            {
                "rule_id": "CERT_EXPIRED",
                "severity": "error",
                "path": source_path,
                "message": f"Certificate expired {abs(days_remaining):.1f} days ago ({na.date().isoformat()}).",
            }
        )
    elif days_remaining < 14:
        findings.append(
            {
                "rule_id": "CERT_EXPIRING_SOON",
                "severity": "warning",
                "path": source_path,
                "message": f"Certificate expires in {days_remaining:.1f} days ({na.date().isoformat()}).",
            }
        )
    if key_info["algorithm"] == "RSA" and int(key_info["key_size"] or 0) < 2048:
        findings.append(
            {
                "rule_id": "CERT_WEAK_RSA_KEY",
                "severity": "error",
                "path": source_path,
                "message": f"RSA key size {key_info['key_size']} bits is below minimum 2048 bits.",
            }
        )
    if sig_hash in ("sha1", "md5"):
        findings.append(
            {
                "rule_id": "CERT_WEAK_SIGNATURE_HASH",
                "severity": "error",
                "path": source_path,
                "message": f"Weak signature hash algorithm '{sig_hash}' detected.",
            }
        )
    if not is_ca:
        findings.extend(
            evaluate_validity_against_schedule(
                validity_days,
                target_phase=target_phase,
                dcv_reuse_days=dcv_reuse_days,
                source_path=source_path,
            )
        )

    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    return {
        "source_path": source_path,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_hex": format(cert.serial_number, "x"),
        "sha256_fingerprint": fingerprint,
        "not_before": nb.isoformat(),
        "not_after": na.isoformat(),
        "validity_days": round(validity_days, 2),
        "days_remaining": round(days_remaining, 2),
        "is_ca": is_ca,
        "is_server_auth": is_server_auth,
        "is_bimi_vmc": is_bimi_vmc,
        "san": sans,
        "key_usage": ku_list,
        "eku_oids": eku_list,
        "public_key": key_info,
        "signature_hash": sig_hash,
        "urls": urls,
        "findings": findings,
    }


def _match_dns_pattern(pattern: str, hostname: str) -> bool:
    pat = pattern.strip().lower().rstrip(".")
    host = hostname.strip().lower().rstrip(".")
    if not pat or not host:
        return False
    if "*" not in pat:
        return pat == host
    # RFC 6125: allow single leftmost wildcard label only (e.g. *.example.com).
    if pat.count("*") != 1 or not pat.startswith("*."):
        return False
    suffix = pat[1:]  # ".example.com"
    if suffix.count(".") < 2:
        return False
    if not host.endswith(suffix):
        return False
    left_label = host[: -len(suffix)]
    return bool(left_label) and "." not in left_label


def hostname_matches_cert(cert: x509.Certificate, hostname: str) -> bool:
    """Return True if hostname matches a DNS or IP SAN per RFC 6125."""
    target = hostname.strip().lower().rstrip(".")
    sans = _extract_sans(cert)
    try:
        ip_obj = ipaddress.ip_address(target)
        return str(ip_obj) in sans["ip"]
    except ValueError:
        pass
    return any(_match_dns_pattern(pat, target) for pat in sans["dns"])


def verify_chain_and_hostname(
    pem_text: str,
    *,
    hostname: str | None = None,
    as_of: str | datetime | None = None,
) -> dict[str, object]:
    """Verify certificate chain ordering, issuer signatures, expiry, and RFC 6125 hostname."""
    certs = parse_pem_certificates(pem_text)
    ref_time = parse_as_of_utc(as_of)
    findings: list[dict[str, object]] = []
    links: list[dict[str, object]] = []

    for idx in range(len(certs) - 1):
        child = certs[idx]
        parent = certs[idx + 1]
        dn_match = child.issuer == parent.subject
        sig_ok = False
        if dn_match:
            try:
                child.verify_directly_issued_by(parent)
                sig_ok = True
            except Exception:
                sig_ok = False
        links.append(
            {
                "position": idx,
                "subject": child.subject.rfc4514_string(),
                "issuer": parent.subject.rfc4514_string(),
                "dn_match": dn_match,
                "signature_valid": sig_ok,
            }
        )
        if not dn_match or not sig_ok:
            findings.append(
                {
                    "rule_id": "CERT_CHAIN_BROKEN",
                    "severity": "error",
                    "path": "chain",
                    "message": f"Chain link {idx} -> {idx + 1} failed {'signature' if dn_match else 'issuer DN'} check.",
                }
            )

    for idx, cert in enumerate(certs):
        if _cert_not_after_utc(cert) < ref_time:
            findings.append(
                {
                    "rule_id": "CERT_CHAIN_MEMBER_EXPIRED",
                    "severity": "error",
                    "path": f"chain[{idx}]",
                    "message": f"Chain certificate [{idx}] ({cert.subject.rfc4514_string()}) is expired.",
                }
            )

    hostname_matched: bool | None = None
    if hostname:
        hostname_matched = hostname_matches_cert(certs[0], hostname)
        if not hostname_matched:
            findings.append(
                {
                    "rule_id": "CERT_HOSTNAME_MISMATCH",
                    "severity": "error",
                    "path": "leaf",
                    "message": f"Hostname '{hostname}' does not match any SAN on leaf certificate.",
                }
            )

    return {
        "chain_length": len(certs),
        "links": links,
        "hostname": hostname,
        "hostname_matched": hostname_matched,
        "valid": not any(f["severity"] == "error" for f in findings),
        "findings": findings,
    }


def audit_bimi_svg(svg_text: str, *, vmc_pem: str | None = None) -> dict[str, object]:
    """Validate BIMI Tiny-PS SVG compliance and optional VMC X.509 certificate EKU OID."""
    findings: list[dict[str, object]] = []
    try:
        root = ET.fromstring(svg_text)
    except (ET.ParseError, DefusedXmlException) as exc:
        return {
            "svg_valid": False,
            "vmc_oid_present": None,
            "findings": [{"rule_id": "BIMI_SVG_MALFORMED", "severity": "error", "path": "bimi.svg", "message": str(exc)}],
        }

    if root.attrib.get("baseProfile") != "tiny-ps":
        findings.append(
            {
                "rule_id": "BIMI_SVG_BASE_PROFILE",
                "severity": "error",
                "path": "bimi.svg",
                "message": "BIMI SVG must set baseProfile='tiny-ps'.",
            }
        )
    if root.attrib.get("version") != "1.2":
        findings.append(
            {
                "rule_id": "BIMI_SVG_VERSION",
                "severity": "error",
                "path": "bimi.svg",
                "message": "BIMI SVG must set version='1.2'.",
            }
        )
    viewbox = (root.attrib.get("viewBox") or "").split()
    if len(viewbox) != 4 or viewbox[2] != viewbox[3]:
        findings.append(
            {
                "rule_id": "BIMI_SVG_VIEWBOX_NOT_SQUARE",
                "severity": "warning",
                "path": "bimi.svg",
                "message": "BIMI SVG viewBox should be square (e.g. '0 0 100 100').",
            }
        )
    for elem in root.iter():
        tag = elem.tag.split("}")[-1].lower()
        if tag in ("script", "foreignobject", "image"):
            findings.append(
                {
                    "rule_id": "BIMI_SVG_FORBIDDEN_ELEMENT",
                    "severity": "error",
                    "path": "bimi.svg",
                    "message": f"Forbidden element <{tag}> found in BIMI Tiny-PS SVG.",
                }
            )
        for attr_name, attr_val in elem.attrib.items():
            if "href" in attr_name.lower() and not str(attr_val).startswith("#"):
                findings.append(
                    {
                        "rule_id": "BIMI_SVG_EXTERNAL_REF",
                        "severity": "error",
                        "path": "bimi.svg",
                        "message": f"External reference '{attr_val}' is forbidden in BIMI Tiny-PS SVG.",
                    }
                )
            if "javascript:" in str(attr_val).lower():
                findings.append(
                    {
                        "rule_id": "BIMI_SVG_SCRIPT_URI",
                        "severity": "error",
                        "path": "bimi.svg",
                        "message": "javascript: URI forbidden in BIMI SVG.",
                    }
                )

    vmc_oid_present: bool | None = None
    if vmc_pem:
        vmc_certs = parse_pem_certificates(vmc_pem)
        _, _, _, vmc_oid_present = _extract_eku_and_ku(vmc_certs[0])
        if not vmc_oid_present:
            findings.append(
                {
                    "rule_id": "BIMI_VMC_MISSING_OID",
                    "severity": "error",
                    "path": "vmc.pem",
                    "message": "VMC certificate is missing Extended Key Usage OID 1.3.6.1.5.5.7.3.31.",
                }
            )

    return {
        "svg_valid": not any(f["severity"] == "error" for f in findings),
        "vmc_oid_present": vmc_oid_present,
        "findings": findings,
    }
