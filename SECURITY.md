# SECURITY.md

## URL- & Download-Wächter - Security Overview

This document provides an overview of the security measures implemented in the "URL- & Download-Wächter" tool and guidelines for source code review.

### ⚠️ Important Disclaimer

**This tool is a local utility for personal use on Windows. It is NOT a replacement for a full antivirus scanner or a enterprise security solution.** It operates with user-level permissions and does not intercept network traffic or system-level malware in real-time beyond file extension heuristics.

---

## 1. Hardening Measures Applied

### Path & Quarantine Security

- **Path Traversal Protection**: All file operations use `pathlib.Path.resolve()` and validate that source and destination paths are strictly within the user's `Downloads` folder using `is_safe_path()`.
- **Symlink/Reparse Point Detection**: The code explicitly checks `Path.is_symlink()` and ignores symbolic links to prevent exploitation via symlink attacks (e.g., pointing a safe path to a malicious system file).
- **Unique Quarantine Names**: Files moved to `_Quarantaene` are renamed using a SHA-256 hash suffix (e.g., `report.pdf.exe` -> `report_<hash>.exe`) to prevent overwriting existing files or clobbering user data.

### Configuration & Input Validation

- **Config Validation (`security_utils.py`)**: The `validate_config()` function strictly checks types and allowed keys. If the config file is corrupted or contains invalid keys, it falls back to hardcoded `DEFAULT_CONFIG` values rather than crashing or executing unexpected behavior.
- **No `eval`/`exec`/`pickle`**: The codebase contains **zero** instances of `eval`, `exec`, or `pickle` usage.
- **No Shell Injection**: All subprocess calls have been removed. The GUI uses `os.startfile()` for Windows folder opening, which is safe from shell injection.

### Privacy & Network

- **No Network Clients/Telemetry**: The code makes **no** outgoing network requests, has no update checks, and contains no telemetry or telemetry-like reporting.
- **Log Sanitization**: Logs contain filename extensions and operation status, but **no** full user paths, IP addresses, or sensitive clipboard content (only the count of removed tracker parameters is logged, e.g., "URL bereinigt: 3 Tracker entfernt.").
- **Log Size**: Logs are kept in memory (CTk textbox) with a "Clear Log" button. No persistent log rotation is implemented beyond the GUI, keeping disk footprint minimal.

### Dependencies & Transparency

- **Pinned Dependencies**: `requirements.txt` uses version ranges (e.g., `customtkinter>=5.2.0,<6.0.0`) to ensure compatibility while allowing security patches.
- **Explicit Imports**: Only `pyperclip`, `watchdog`, and `customtkinter` are required. No opaque or unknown packages are used.

---

## 2. Source Code Review Checklist

When reviewing or building upon this code, please verify the following:

- [ ] **Config Loading**: Ensure `security_utils.validate_config()` is called before any operational logic uses the config.
- [ ] **Path Sanitization**: Verify that all `shutil.move` or file operations in `watcher.py` pass through `is_safe_path()`.
- [ ] **Symlink Handling**: Confirm that `Path.is_symlink()` checks are active before moving files.
- [ ] **Version Compatibility**: Check `requirements.txt` for any new additions against the listed version ranges.
- [ ] **No Code Execution**: Verify no dynamic code execution strings are introduced.

---

## 3. How to Run a Basic Safety Check

1.  **Install dependencies**:
    ```bash
    pip install -r requirements.txt
    ```
2.  **Run the application**:
    ```bash
    python main.py
    ```
3.  **Check the Console/Logs**: Look for `[SECURITY]` prefixed messages in the GUI log area, which indicate path checks or config fallbacks.

---

## 4. Reporting Issues

If you find a security vulnerability or a bypass of the path checks, please report it responsibly. The goal of this tool is defensive/educational use to monitor local download safety.

---

## 5. Security Configuration Levels

The tool supports three protection levels configurable via `config.json`:

- **`quarantaene` (High)**: All suspicious files are moved to `_Quarantaene` with SHA-256 hash renaming. No automatic execution or opening.
- **`medium`**: Suspicious files are moved to `_Quarantaene` but may allow user-initiated opening after confirmation.
- **`hard`**: Maximum protection - all potentially harmful operations are blocked, only whitelisted file types are allowed.
- **Dry-Run mode**: Configuration option that logs all actions without actually moving or modifying files, useful for testing and verification.

---

## 6. Secret-Scan Masking

The Secret Scan module ensures that all detected secrets are displayed in masked format only:

- Pattern type is identified (e.g., AWS key, GitHub token, bearer token)
- Secret value is replaced with masked characters (e.g., `AKIA...xxxx` or `ghp_xxxx`)
- Only the pattern type and masked value are logged, never the full secret
- Secret contents are never stored in logs, crash reports, or telemetry