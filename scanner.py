import argparse
import json
import os
import re
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List

TOOL_VERSION = "1.1.0"

PATTERNS = {
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "GitHub Personal Token": re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"),
    "Stripe Live Secret Key": re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
    "OpenAI API Key": re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{32,}"),
    "Anthropic API Key": re.compile(r"sk-ant-[A-Za-z0-9_\-]{32,}"),
    "Private Key Header": re.compile(r"-----BEGIN (?:RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY-----"),
    "Hardcoded Database URL": re.compile(r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?):\/\/[^:\s]+:[^@\s]+@[^\s\"']+"),
}

FIX_HINTS = {
    "AWS Access Key": "Revoke the key in AWS IAM and move credentials to environment variables or a secret manager.",
    "GitHub Personal Token": "Revoke the token in GitHub settings and inject it via GitHub Actions secrets.",
    "Stripe Live Secret Key": "Roll the live key in the Stripe Dashboard and store it outside version control.",
    "OpenAI API Key": "Revoke the API key in your provider console and load it from environment variables.",
    "Anthropic API Key": "Revoke the key in the Anthropic Console and move it to server-side secrets.",
    "Private Key Header": "Remove the private key file from git history, rotate the key pair, and update .gitignore.",
    "Hardcoded Database URL": "Remove embedded database credentials from source code and use secret environment variables.",
}

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
TEXT_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".env", ".json",
    ".yaml", ".yml", ".toml", ".sh", ".txt", ".md", ".tf",
}


def scan_path(root_dir: str) -> tuple[int, List[Dict[str, Any]]]:
    findings: List[Dict[str, Any]] = []
    files_checked = 0
    rule_ids = {name: f"KLV-SEC-{idx:03d}" for idx, name in enumerate(PATTERNS.keys(), start=1)}

    for current_root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for filename in files:
            ext = os.path.splitext(filename)[1].lower()
            if ext not in TEXT_EXTS and not filename.startswith(".env"):
                continue

            filepath = os.path.join(current_root, filename)
            files_checked += 1

            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    for line_no, line in enumerate(f, start=1):
                        for label, pattern in PATTERNS.items():
                            if pattern.search(line):
                                rule_id = rule_ids[label]
                                fix = FIX_HINTS.get(
                                    label,
                                    "Remove hardcoded secrets and store them in a secret manager.",
                                )
                                findings.append(
                                    {
                                        "rule_id": rule_id,
                                        "severity": "HIGH",
                                        "label": label,
                                        "message": f"Potential {label} detected",
                                        "file": filepath,
                                        "line": line_no,
                                        "fix": fix,
                                    }
                                )
                                print(f"  [!] {filepath}:{line_no} -> {label} ({rule_id})")
                                print(f"      Fix: {fix}")
            except OSError:
                continue

    print("\n------------------------------------------------------------")
    print(f"Kolanvi Core v{TOOL_VERSION}: scanned {files_checked} files, {len(findings)} findings.")
    print("Privacy: 100% local execution inside runner (0 bytes sent to external AI).")
    print("Upgrade: Live URL & JS bundle leak monitoring, Cloud IaC & Team alerts -> https://kolanvi.com")
    print("------------------------------------------------------------\n")
    return files_checked, findings


def build_sarif_report(findings: List[Dict[str, Any]], tool_version: str = TOOL_VERSION) -> Dict[str, Any]:
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for item in findings:
        rule_id = item["rule_id"]
        message_text = item["message"]
        fix_text = item["fix"]
        file_path = str(item["file"]).replace("\\", "/").lstrip("./")
        line_num = max(1, int(item["line"]))

        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("-", ""),
                "shortDescription": {"text": message_text},
                "fullDescription": {"text": f"{message_text}. Recommended fix: {fix_text}"},
                "defaultConfiguration": {"level": "error"},
                "properties": {"tags": ["security", "kolanvi", "secrets"]},
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": "error",
                "message": {"text": f"{message_text} | Fix: {fix_text}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": file_path},
                            "region": {"startLine": line_num},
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
                        "name": "Kolanvi",
                        "version": tool_version,
                        "informationUri": "https://kolanvi.com",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def parse_requirements_txt(path: Path) -> List[Dict[str, str]]:
    deps: List[Dict[str, str]] = []
    if not path.exists():
        return deps
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9_.\-]*)", line)
        if match:
            deps.append({
                "name": match.group(1),
                "version": match.group(2) or "unspecified",
                "ecosystem": "pypi",
            })
    return deps


def parse_package_json(path: Path) -> List[Dict[str, str]]:
    deps: List[Dict[str, str]] = []
    if not path.exists():
        return deps
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return deps

    for section in ("dependencies", "devDependencies"):
        block = data.get(section)
        if isinstance(block, dict):
            for pkg, ver in block.items():
                clean_ver = str(ver).lstrip("^~>=< ") or "unspecified"
                deps.append({"name": str(pkg), "version": clean_ver, "ecosystem": "npm"})
    return deps


def build_cyclonedx_sbom(target_dir: Path, tool_version: str = TOOL_VERSION) -> Dict[str, Any]:
    components: List[Dict[str, Any]] = []
    seen = set()
    found_deps: List[Dict[str, str]] = []

    for req_file in target_dir.rglob("requirements.txt"):
        if any(part in SKIP_DIRS for part in req_file.parts):
            continue
        found_deps.extend(parse_requirements_txt(req_file))

    for pkg_file in target_dir.rglob("package.json"):
        if any(part in SKIP_DIRS for part in pkg_file.parts):
            continue
        found_deps.extend(parse_package_json(pkg_file))

    for dep in found_deps:
        purl_type = "pypi" if dep["ecosystem"] == "pypi" else "npm"
        purl = f"pkg:{purl_type}/{dep['name']}@{dep['version']}"
        key = (purl, dep["version"])
        if key in seen:
            continue
        seen.add(key)
        components.append(
            {
                "type": "library",
                "name": dep["name"],
                "version": dep["version"],
                "purl": purl,
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "Kolanvi", "name": "kolanvi-scanner", "version": tool_version}]
        },
        "components": components,
    }


def parse_bool(value: str) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def main() -> int:
    parser = argparse.ArgumentParser(description="Kolanvi deterministic local security scanner")
    parser.add_argument("path", nargs="?", default=".", help="Target directory to scan")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text", help="Stdout format")
    parser.add_argument("--sarif-out", default="", help="Write SARIF 2.1.0 report to file")
    parser.add_argument("--sbom-out", default="", help="Write CycloneDX 1.5 SBOM JSON to file")
    parser.add_argument("--fail-on-findings", default="true", help="Exit with code 1 if findings exist")
    args = parser.parse_args()

    target = Path(args.path)
    if not target.exists():
        print(f"Error: path does not exist: {args.path}", file=sys.stderr)
        return 2

    _, findings = scan_path(str(target))

    sarif_data = build_sarif_report(findings, tool_version=TOOL_VERSION)
    if args.sarif_out:
        Path(args.sarif_out).write_text(json.dumps(sarif_data, indent=2), encoding="utf-8")
        print(f"SARIF report written to: {args.sarif_out}")
    elif args.format == "sarif":
        print(json.dumps(sarif_data, indent=2))
    elif args.format == "json":
        print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))

    if args.sbom_out:
        sbom_data = build_cyclonedx_sbom(target, tool_version=TOOL_VERSION)
        Path(args.sbom_out).write_text(json.dumps(sbom_data, indent=2), encoding="utf-8")
        print(f"CycloneDX SBOM written to: {args.sbom_out} ({len(sbom_data['components'])} components)")

    if findings and parse_bool(args.fail_on_findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
