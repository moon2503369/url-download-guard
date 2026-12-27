# URL & Download Guard

![logo](assets/logo.ico "URL & Download Guard Logo")

A lightweight, local Windows utility combining protection and organization features under one interface:

1. **URL Guard** – strips tracking parameters from copied URLs
2. **Download Guard** – quarantines suspicious downloads
3. **Auto Sorter** – sorts safe files into categories
4. **Metadata Stripper** – removes EXIF data from images
5. **Secret Scan** – detects leftover secrets in code

All modules run locally, with no network access and no telemetry.

[![GitHub](https://img.shields.io/github/license/moon2503369/url-download-guard?color=brightgreen)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](python)
[![Windows](https://img.shields.io/badge/Windows-10%2F11-lightgray)](windows)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](pull-requests)

## 📦 Download

[Download Windows EXE](dist/URL-Download-Waechter.exe) • [Source Code](https://github.com/moon2503369/url-download-guard)

## Module Overview

| Module | GUI Tab | Function |
| :--- | :--- | :--- |
| `cleaner.py` | Guard | Monitors the clipboard, strips tracking parameters (`utm_source`, `fbclid`, `gclid`, etc.) from copied `http`/`https` URLs, and writes the cleaned URL back. |
| `watcher.py` | Guard | Watches the Windows Downloads folder in real time. Moves files with suspicious extensions (`.exe`, `.bat`, `.vbs`, etc.) or double extensions (`.pdf.exe`) into the `_Quarantaene` subfolder. Never deletes files. Ignores temporary browser files (`.crdownload`, `.part`, `.tmp`). |
| `sorter.py` | Sorter | Rule-based sorting of safe files into configurable subfolders (e.g. 3D assets `.fbx`, `.blend`, `.obj` to `3D_Assets/`, archives to `Archive/`, documents to `Dokumente/`). Files in `_Quarantaene` or with suspicious/double extensions are strictly ignored. Collision protection prevents overwriting. Includes an "Auto-Sortierung an/aus" toggle and a **Preview (Dry-Run)** button in the GUI. |
| `metadata_stripper.py` | Metadata | Strips EXIF/metadata from images (JPG, PNG, WebP, TIFF, etc.) locally via Pillow; optional fallback via `exiftool` (argument list, no `shell=True`). Cleaned copies are placed in `_Bereinigt` – originals remain untouched. Includes its own toggle and a clean-folder button. |
| `secret_scanner.py` | Secret Scan | Scans a selectable project folder locally for common secret patterns: private keys, bearer tokens, AWS/GitHub/GitLab/Slack token prefixes, and `.env` matches. Ignores `.git/`, `__pycache__/`, `venv/`, `node_modules/`, and binary files. Matches appear exclusively **masked** in the system log – secret contents are never logged or stored. |
| `security_utils.py` | (no tab) | Central security library: validates `config.json` (types, allowed keys, safe defaults) and provides `is_safe_path()` for path-traversal and symlink protection. Shared across all modules. |
| `main.py` | – | GUI (CustomTkinter, Dark Mode) with tab navigation, global on/off toggle, and shared system log. |
| `config.json` | – | Runtime configuration (created automatically, not committed to Git). |
| `config.example.json` | – | Example configuration **without personal paths or usernames**; copy as a template (`config.example.json` -> `config.json`). |

## 🛠 Installation

Make sure Python is installed. Install the dependencies inside the project folder:

```bash
pip install -r requirements.txt
```

Note: Metadata stripping requires `Pillow`, which is installed automatically via `requirements.txt`.

## ▶ Running

Start the tool with:

```bash
python main.py
```

## 🛠 Build (optional)

To build a Windows EXE, run the PowerShell script:

```powershell
.\build_exe.ps1
```

This creates `dist\URL-Download-Waechter.exe` in the project folder.  
Notes:
- The first run creates the `build/` and `dist/` folders.
- The first run requires an internet connection to download dependencies.
- The EXE is console-less and uses Dark Mode with CustomTkinter.
- `config.example.json` should be copied to `config.json` before the first run.
- The tool runs with no network access and no telemetry.

## ⚙ Configuration

`config.json` is created automatically on first run. You can:

* Customize the list of tracking parameters to remove.
* Extend the list of suspicious file extensions.
* Add extra file extensions to ignore.
* Expand sorting rules (`sorting_rules`) with custom categories and extensions.

`config.example.json` serves as a clean template without personal data – copy it to `config.json` and adjust as needed.

## 📄 .gitignore Note (Cleanup)

`.gitignore` excludes local and personal data from the Git repository:

* `config.json` – holds your personal configuration; the template `config.example.json` is committed.
* `_Quarantaene/`, `_Bereinigt/` – your local quarantine and cleaned-file folders.
* `__pycache__/`, `*.pyc` – Python cache.
* `*.log`, `*.tmp`, `*.part`, `*.crdownload` – temporary files.
* `.env`, `.venv`, `venv/`, `env/` – virtual environments and local secrets.

**Important:** If the project was accidentally committed with `config.json` or similar files, remove it from the index with `git rm --cached config.json` and clean up if needed (`git gc`). The file stays locally without being tracked.

## 🔒 Privacy & Security

* **No network access**: No network clients, updaters, or telemetry.
* **Delete protection**: Files are never deleted – only moved (quarantine/sorting).
* **No plaintext secrets in logs**: Secret Scan only shows masked matches (path + line + pattern type).
* **Path-traversal protection**: File operations go through `security_utils.is_safe_path()`.
* **No `eval`/`exec`/`pickle` and no `shell=True`**.

A full security overview is available in `SECURITY.md`.

## ⚠️ Limitations

This tool is a local helper and **not a replacement for a full antivirus scanner**. It only detects suspicious file extensions heuristically, does not scan file contents for malware, and cannot detect zipped or obfuscated malware.

## 📄 License

Licensed under the [MIT License](LICENSE).

---

&copy; 2026 moon2503369