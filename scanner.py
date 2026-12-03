import os
import re
import sys

PATTERNS = {
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "GitHub Token": re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"),
    "Stripe Live Key": re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
    "OpenAI Key": re.compile(r"sk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}"),
    "Private Key Header": re.compile(r"-----BEGIN (RSA|EC|OPENSSH|DSA) PRIVATE KEY-----"),
}

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
TEXT_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".env", ".json", ".yaml", ".yml", ".toml", ".sh", ".txt", ".md"}


def scan_path(root_dir: str) -> int:
    findings = 0
    files_checked = 0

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
                                findings += 1
                                print(f"  [!] {filepath}:{line_no} -> {label}")
            except OSError:
                continue

    print(f"\nKolanvi Lite: scanned {files_checked} files, {findings} findings (0 bytes egress, RAM-only).")
    print("Full live URL audit, Cloud IaC & extended ruleset: https://kolanvi.com\n")
    return 1 if findings > 0 else 0


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    sys.exit(scan_path(target))
