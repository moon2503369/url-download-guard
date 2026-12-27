"""
Local secret scanner for the URL- & Download-Waechter project.

Scans a selectable project folder for typical secret patterns (private keys,
bearer tokens, AWS/GitHub-like prefixes, .env hits) using regex.

Privacy by design:
- Only the *relative file path, line number and pattern kind* are reported.
- Secret content is NEVER logged, printed, or written to any file.
- No network access. No telemetry.

Path safety:
- Uses security_utils.is_safe_path() to validate every scanned file
  against the scan root (path traversal / symlink protection).
- Ignores .git/, __pycache__/, venv/, env/, .venv/, node_modules/
  and binary files.
"""
import os
import re
import logging
from pathlib import Path

import security_utils

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Directories ignored during scan (compared case-insensitively)
IGNORED_DIRS = {".git", "__pycache__", "venv", ".venv", "env", "node_modules"}

# Binary/skip extensions
BINARY_EXTS = {
    ".exe", ".dll", ".sys", ".bin", ".o", ".a", ".so", ".class", ".jar",
    ".pyc", ".pyd", ".ico", ".png", ".jpg", ".jpeg", ".gif", ".bmp",
    ".webp", ".avif", ".heic", ".pdf", ".zip", ".7z", ".tar", ".gz",
    ".rar", ".sqlite", ".db", ".wasm", ".msi", ".woff", ".woff2",
}

# Max file size to read (larger files are skipped)
MAX_FILE_SIZE = 2 * 1024 * 1024  # 2 MB

# Secret regex patterns. Note: all patterns use double-quoted raw strings;
# quotes inside character classes are escaped as [\"'] so the strings parse.
SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("AWS Secret Key", re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}")),
    ("GitHub Token (classic)", re.compile(r"ghp_[A-Za-z0-9]{36}")),
    ("GitHub OAuth Token", re.compile(r"gho_[A-Za-z0-9]{36}")),
    ("GitHub Fine-grained PAT", re.compile(r"github_pat_[A-Za-z0-9_]{40,}")),
    ("GitLab Token", re.compile(r"glpat-[A-Za-z0-9\-_]{20,}")),
    ("Slack Token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Private Key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Bearer Token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}")),
    ("Password-Zuweisung", re.compile(r"(?i)\b(password|passwd|pwd)\b\s*[:=]\s*[\"']?[^\s\"']{8,}")),
    ("API-Key-Zuweisung", re.compile(r"(?i)\b(api[_-]?key|apikey)\b\s*[:=]\s*[\"']?[A-Za-z0-9_\-\.]{8,}")),
]

# Keywords that mark an .env variable as secret-worthy (substring match, uppercased)
ENV_SECRET_KEYWORDS = ("API_KEY", "SECRET", "PASSWORD", "TOKEN", "ACCESS_KEY", "PRIVATE_KEY")


class SecretScanner:
    """
    Scans files in a folder for secret patterns.
    Reports findings ONLY as (relative_path, pattern_kind, line_number) -
    never the secret content itself.
    """

    def __init__(self, log_callback, base_dir=None, config_path="config.json"):
        self.log_callback = log_callback
        self.base_dir = str(Path(base_dir)) if base_dir else str(Path.cwd())
        self.config_path = config_path
        self.enabled = True
        # Masked findings only: [(rel_path, kind, line), ...]
        self.results = []

    def _env_line_is_secret(self, line):
        """True if an .env assignment line carries a secret-looking key."""
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            return False
        if "=" not in stripped:
            return False
        key = stripped.split("=", 1)[0].strip().upper()
        return any(k in key for k in ENV_SECRET_KEYWORDS)

    def scan_file(self, file_path, scan_root):
        """
        Scans a single file. Returns masked findings [(rel_path, kind, line)].
        Secret values are never included in the result.
        """
        p = Path(file_path)
        try:
            # Path validation: skip symlinks and anything outside the scan root
            if p.is_symlink():
                return []
            if not security_utils.is_safe_path(str(p), str(scan_root)):
                return []

            if p.stat().st_size > MAX_FILE_SIZE:
                return []

            # Binary sniff: skip files containing NULL bytes early
            with open(p, "rb") as bf:
                if b"\x00" in bf.read(1024):
                    return []

            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except Exception:
            return []

        findings = []
        seen_kinds = set()
        try:
            rel = os.path.relpath(str(p), str(scan_root))
        except ValueError:
            rel = p.name
        is_env = p.name.lower().startswith(".env")

        for idx, line in enumerate(lines, start=1):
            for kind, pattern in SECRET_PATTERNS:
                if kind in seen_kinds:
                    continue
                if pattern.search(line):
                    seen_kinds.add(kind)
                    findings.append((rel, kind, idx))
            if is_env and ".env-Schluessel" not in seen_kinds:
                if self._env_line_is_secret(line):
                    seen_kinds.add(".env-Schluessel")
                    findings.append((rel, ".env-Schluessel", idx))
        return findings

    def scan_folder(self, folder_path=None):
        """
        Scans all text files in a folder (default: base_dir).
        Returns masked findings [(rel_path, kind, line), ...].
        """
        if not self.enabled:
            self.log_callback("Secret-Scan ist deaktiviert (Wächter pausiert).")
            return []

        target = Path(folder_path) if folder_path else Path(self.base_dir)
        try:
            if not target.exists() or not target.is_dir():
                self.log_callback(f"Secret-Scan: Ordner nicht gefunden: {target}")
                return []
            if target.is_symlink():
                self.log_callback("SECURITY: Secret-Scan abgebrochen – Symbolic Link wird ignoriert.")
                return []
        except Exception as e:
            self.log_callback(f"Secret-Scan: Fehler beim Prüfen des Ordners: {e}")
            return []

        scan_root = target.resolve()
        self.log_callback(f"Secret-Scan gestartet: {scan_root}")

        findings = []
        files_checked = 0
        try:
            for root, dirs, files in os.walk(scan_root):
                # Prune ignored directories and symlinked dirs in-place
                dirs[:] = [
                    d for d in dirs
                    if d.lower() not in IGNORED_DIRS
                    and not Path(root, d).is_symlink()
                ]
                for name in files:
                    fpath = Path(root) / name
                    if fpath.suffix.lower() in BINARY_EXTS:
                        continue
                    files_checked += 1
                    findings.extend(self.scan_file(fpath, scan_root))
        except Exception as e:
            self.log_callback(f"Secret-Scan: Fehler beim Durchsuchen: {e}")

        # Deduplicate (one entry per file + kind)
        findings = list(dict.fromkeys(findings))

        # Log findings ONLY in masked form: relative path + line + kind
        if findings:
            self.log_callback(f"Secret-Scan: {len(findings)} Treffer in {files_checked} Dateien (maskiert):")
            for rel, kind, line in findings:
                self.log_callback(f"SECRET: {rel} (Zeile {line}) – {kind} [Inhalt maskiert]")
        else:
            self.log_callback(f"Secret-Scan abgeschlossen: keine Treffer ({files_checked} Dateien geprüft).")

        self.results = findings
        return findings
