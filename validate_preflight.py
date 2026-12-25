"""Automated preflight gate for CertAirlock-100 (UTF-8 LF, AST kw-only, license, VSIX, action.yml, MCP)."""

from __future__ import annotations

import ast
import json
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TEXT_EXTS = {".py", ".js", ".cjs", ".cts", ".json", ".md", ".yml", ".yaml", ".toml", ".txt"}
BANNED_TERMS = ("certifi", "gpl", "lgpl", "agpl", "mpl-2.0", "mpl 2.0", "fido2")
SECRET_PATTERNS = (
    re.compile(r"polar_oat_[A-Za-z0-9_-]{10,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
)


def check_text_files() -> int:
    count = 0
    for p in sorted(ROOT.rglob("*")):
        rel = p.relative_to(ROOT)
        if any(part in ("__pycache__", ".pytest_cache", "dist", "node_modules") for part in rel.parts):
            continue
        if not p.is_file() or p.suffix.lower() not in TEXT_EXTS:
            continue
        raw = p.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"BOM found in {rel}"
        assert b"\r" not in raw, f"CR/CRLF found in {rel}"
        assert raw.endswith(b"\n"), f"Missing trailing LF in {rel}"
        text = raw.decode("utf-8")
        if p.name != "validate_preflight.py":
            for pat in SECRET_PATTERNS:
                assert not pat.search(text), f"Secret match in {rel}"
        count += 1
    return count


def check_kwonly_args() -> int:
    funcs = 0
    for p in sorted(ROOT.rglob("*.py")):
        rel = p.relative_to(ROOT)
        if any(part in ("__pycache__", ".pytest_cache", "dist") for part in rel.parts):
            continue
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(rel))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                funcs += 1
                pos = len(node.args.posonlyargs) + len(node.args.args)
                total = pos + len(node.args.kwonlyargs)
                if total > 4:
                    assert pos <= 4 and len(node.args.kwonlyargs) > 0, (
                        f"{rel}:{node.name} has {total} params with {pos} positional; must use '*'"
                    )
    return funcs


def check_action_yml() -> int:
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    m = re.search(r'^description:\s*"([^"]+)"\s*$', text, flags=re.M)
    assert m, "Missing description in action.yml"
    length = len(m.group(1))
    assert length < 125, f"action.yml description too long: {length}"
    return length


def check_licenses_and_surfaces() -> dict[str, object]:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'license = "MIT"' in pyproject
    assert "truststore>=0.10.5" in pyproject
    lower = pyproject.lower()
    for term in BANNED_TERMS:
        assert term not in lower, f"Banned dependency term '{term}' in pyproject.toml"

    server_json = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert server_json["packages"][0]["identifier"] == "cert-airlock-100"

    actor_json = json.loads((ROOT / ".actor/actor.json").read_text(encoding="utf-8"))
    assert actor_json["usesStandbyMode"] is True
    assert actor_json["webServerMcpPath"] == "/mcp"

    openapi_json = json.loads((ROOT / "openapi.json").read_text(encoding="utf-8"))
    assert openapi_json["openapi"] == "3.1.0"
    assert "/mcp" in openapi_json["paths"]

    vsix_files = list((ROOT / "vscode").glob("*.vsix"))
    assert len(vsix_files) == 1, f"Expected 1 VSIX, found {vsix_files}"
    with zipfile.ZipFile(vsix_files[0], "r") as zf:
        assert zf.testzip() is None
        mf = zf.read("extension.vsixmanifest")
        assert b"<GalleryFlags>Public</GalleryFlags>" in mf
        assert b'Publisher="GodParticle"' in mf
        pkg = json.loads(zf.read("extension/package.json").decode("utf-8"))
        assert pkg["publisher"] == "GodParticle"
        assert pkg["contributes"]["mcpServerDefinitionProviders"][0]["id"] == "cert-airlock-100"

    wheels = list((ROOT / "dist").glob("cert_airlock_100-*.whl"))
    assert len(wheels) == 1, f"Expected 1 wheel in dist/, found {wheels}"

    return {
        "vsix": vsix_files[0].name,
        "wheel": wheels[0].name,
        "openapi_paths": len(openapi_json["paths"]),
    }


def main() -> int:
    files = check_text_files()
    funcs = check_kwonly_args()
    action_len = check_action_yml()
    surfaces = check_licenses_and_surfaces()
    print(
        json.dumps(
            {
                "status": "PASS",
                "utf8_lf_files_verified": files,
                "python_functions_kwonly_verified": funcs,
                "action_description_chars": action_len,
                "copyleft_dependencies": 0,
                **surfaces,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
