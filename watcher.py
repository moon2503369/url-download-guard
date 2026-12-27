import os
import time
import json
import shutil
import hashlib
import logging
from datetime import datetime, timedelta
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from pathlib import Path

# Import security utilities as module
import security_utils
from security_utils import DEFAULT_CONFIG

# Configure module-specific logger
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Common "safe" extensions that are frequently spoofed as prefixes in double extensions
COMMON_SAFE_PREFIXES = [
    ".pdf", ".docx", ".doc", ".txt", ".csv", ".xlsx", ".pptx", ".zip", ".rar", ".7z",
    ".jpg", ".jpeg", ".png", ".webp", ".gif", ".svg", ".bmp",
    ".mp4", ".mkv", ".avi", ".mov", ".mp3", ".wav", ".flac",
    ".fbx", ".blend", ".obj", ".stl", ".gltf", ".glb", ".dae",
]


class DownloadHandler(FileSystemEventHandler):
    def __init__(self, log_callback, config_path="config.json", config=None, sorter=None):
        self.log_callback = log_callback
        self.config_path = config_path
        self.sorter = sorter
        if config is not None:
            self.config = config
        else:
            self.load_config()
        self.downloads_path = str(Path.home() / "Downloads")
        self._now = datetime.now

        # Resolve quarantine path safely (inside Downloads folder)
        self.quarantine_path = str(Path(self.downloads_path) / self.config.get("quarantine_folder", "_Quarantaene"))

        # Ensure quarantine folder exists and is safe
        if not security_utils.is_safe_path(self.quarantine_path, self.downloads_path):
            logger.critical(f"SECURITY: Configured quarantine folder '{self.quarantine_path}' resolves outside of downloads folder. Using safe default.")
            self.quarantine_path = str(Path(self.downloads_path) / DEFAULT_CONFIG["quarantine_folder"])

        if not os.path.exists(self.quarantine_path):
            try:
                os.makedirs(self.quarantine_path, exist_ok=True)
            except OSError as e:
                logger.error(f"Could not create quarantine folder: {e}")

    def load_config(self):
        try:
            self.config = security_utils.validate_config(self.config_path)
        except Exception:
            self.config = DEFAULT_CONFIG

    def _has_spoof_extension(self, filename):
        """
        Prüft auf Doppel-Endungen und Spoofs (z. B. file.pdf.exe, rechnung.docx.scr).
        Baut auf COMMON_SAFE_PREFIXES + config-suspicious_extensions auf.
        """
        parts = filename.lower().split('.')
        if len(parts) <= 2:
            return False, ""

        last_ext = "." + parts[-1]
        prev_ext = "." + parts[-2]

        suspicious_exts = [e.lower() if not e.startswith(".") else e.lower()
                           for e in self.config.get("suspicious_extensions", [])]

        # Double extension where prefix looks like a safe document/media type
        if prev_ext in COMMON_SAFE_PREFIXES and last_ext in suspicious_exts:
            return True, f"Doppel-Endung erkannt: {prev_ext}{last_ext}"

        # Also flag any unknown extension after a common safe prefix (e.g. file.pdf.xyz)
        if prev_ext in COMMON_SAFE_PREFIXES and last_ext not in suspicious_exts and last_ext not in self.config.get("ignore_extensions", []):
            return True, f"Verdächtige Endung nach sicherer Vorsilbe: {prev_ext}{last_ext}"

        return False, ""

    def _is_allowlisted(self, filename):
        """Allowlist by exact name or extension (case-insensitive)."""
        if not filename:
            return False
        # Exact name match
        allowlist_names = [n.lower() for n in self.config.get("allowlist_names", [])]
        if filename.lower() in allowlist_names:
            return True
        # Extension match
        ext = os.path.splitext(filename)[1].lower()
        allowlist_exts = [e.lower() if not e.startswith(".") else e.lower()
                          for e in self.config.get("allowlist_extensions", [])]
        if ext in allowlist_exts:
            return True
        return False

    def _unique_dest_path(self, dest_dir, filename):
        """Generates a non-conflicting destination path (collision protection)."""
        dest = os.path.join(dest_dir, filename)
        counter = 0
        name, ext = os.path.splitext(filename)
        while os.path.exists(dest):
            hash_suffix = hashlib.sha256(f"{filename}_{counter}".encode()).hexdigest()[:6]
            dest = os.path.join(dest_dir, f"{name}_{hash_suffix}{ext}")
            counter += 1
            if counter > 50:
                return None
        return dest

    def _log_action(self, action, filename, reason):
        """Centralized log entry with level and action."""
        self.log_callback(f"{action}: {filename} – {reason}")

    def process_file(self, file_path):
        """
        Processes a newly created/moved file according to the configured aggression level.
        Levels (cumulative):
          - quarantaene (default): quarantine double-extensions & spoofs only.
          - medium: + quarantine executables/scripts; permanent delete 0-byte fragments if allowed.
          - hard: + quarantine archives with script risk & unknown extensions; permanent delete stale temps if allowed.
        """
        # Security: Immediate existence and path check
        try:
            p = Path(file_path)
            if not p.exists():
                return
            # Check for symlinks BEFORE resolving (resolve() dereferences them)
            if p.is_symlink():
                self.log_callback(f"SECURITY: Symbolic Link erkannt, wird ignoriert: {file_path}")
                return
            resolved_path = p.resolve()
        except Exception:
            return

        filename = resolved_path.name
        ext = resolved_path.suffix.lower()

        # Check if already inside special subfolders
        if self.quarantine_path in str(resolved_path):
            return
        cleaned_folder = str(Path(self.downloads_path) / "_Bereinigt")
        if cleaned_folder in str(resolved_path):
            return

        # Allowlist check (skip processing entirely)
        if self._is_allowlisted(filename):
            self.log_callback(f"UEBERSPRUNGEN: {filename} (Allowlist-Eintrag)")
            return

        # Wait briefly to ensure file system stability
        time.sleep(0.5)

        level = self.config.get("aggression_level", DEFAULT_CONFIG["aggression_level"])
        suspicious_exts = [e.lower() if not e.startswith(".") else e.lower()
                           for e in self.config.get("suspicious_extensions", [])]
        ignore_exts = [e.lower() for e in self.config.get("ignore_extensions", [])]

        # Determine staging
        action = None      # "QUARANTAENE" or "GELOESCHT"
        reason = None
        dest_path = None

        # --- Stage 1: Double extensions / spoofs (all levels) ---
        has_spoof, spoof_reason = self._has_spoof_extension(filename)
        if has_spoof:
            action = "QUARANTAENE"
            reason = spoof_reason
            dest_path = self._unique_dest_path(self.quarantine_path, filename)

        # --- Stage 2: medium + hard ---
        elif level in ("medium", "hard") and ext in suspicious_exts:
            # Executable / script extension
            action = "QUARANTAENE"
            reason = f"Verdächtige Endung ({ext})"
            dest_path = self._unique_dest_path(self.quarantine_path, filename)

        # --- Stage 3: hard only ---
        elif level == "hard":
            # Archives with script risk (.zip/.rar/.7z containing scripts is hard to detect statically,
            # so we flag any archive extension in suspicious_exts as risk when hard)
            if ext in [".zip", ".rar", ".7z", ".tar", ".gz", ".bz2"]:
                action = "QUARANTAENE"
                reason = f"Archiv mit möglichem Skript-Risiko ({ext})"
                dest_path = self._unique_dest_path(self.quarantine_path, filename)
            # Unknown extensions (not in safe lists) -> quarantine
            elif ext not in COMMON_SAFE_PREFIXES and ext not in suspicious_exts and ext not in ignore_exts:
                action = "QUARANTAENE"
                reason = f"Unbekannte Endung ({ext}) im HARD-Modus"
                dest_path = self._unique_dest_path(self.quarantine_path, filename)

        # --- Permanent delete: 0-byte fragments (medium + hard) ---
        if action is None and self.config.get("allow_permanent_delete", False):
            try:
                if resolved_path.is_file() and resolved_path.stat().st_size == 0:
                    action = "GELOESCHT"
                    reason = "0-Byte-Fragment"
            except Exception:
                pass

        # --- Permanent delete: stale temp files (hard only) ---
        if action is None and level == "hard" and self.config.get("allow_permanent_delete", False):
            if ext in ignore_exts:
                try:
                    mtime = datetime.fromtimestamp(resolved_path.stat().st_mtime)
                    if self._now() - mtime > timedelta(hours=self.config.get("stale_temp_hours", 24)):
                        action = "GELOESCHT"
                        reason = f"Verwaiste temporäre Datei älter als {self.config.get('stale_temp_hours', 24)}h"
                except Exception:
                    pass

        # --- Execute action ---
        if action == "QUARANTAENE":
            if dest_path is None:
                self.log_callback(f"FEHLER: Konnte eindeutigen Quarantäne-Namen für {filename} nicht generieren.")
                return
            self._move_to_quarantine(resolved_path, dest_path, reason)

        elif action == "GELOESCHT":
            self._delete_file(resolved_path, reason)

        else:
            self.log_callback(f"UEBERSPRUNGEN: {filename} – als sicher eingestuft (Stufe: {level})")
            # Trigger automatic sorting if sorter is attached and enabled
            if self.sorter and self.sorter.enabled:
                self.sorter.sort_file(resolved_path)

    def _move_to_quarantine(self, source_path, dest_path, reason):
        """Moves file with Windows retry logic and strict path checks."""
        retries = 5
        for i in range(retries):
            try:
                # Final safety check: ensure dest is still inside quarantine folder
                if not security_utils.is_safe_path(dest_path, self.quarantine_path):
                    self.log_callback(f"SECURITY: Zielpfad {dest_path} verlässt den Quarantäne-Ordner. Abbruch.")
                    return

                if not os.path.exists(source_path):
                    self.log_callback(f"Download-Wächter: Datei {source_path.name} wurde vor dem Verschieben entfernt.")
                    return

                shutil.move(str(source_path), str(dest_path))
                self.log_callback(f"QUARANTAENE: {source_path.name} nach _Quarantaene verschoben. Grund: {reason}")
                break

            except PermissionError:
                if i < retries - 1:
                    wait_time = 0.5 * (i + 1)
                    self.log_callback(f"Download-Wächter: Datei {source_path.name} blockiert, warte {wait_time}s...")
                    time.sleep(wait_time)
                else:
                    self.log_callback(f"FEHLER: {source_path.name} ist dauerhaft blockiert und konnte nicht verschoben werden.")
            except Exception as e:
                self.log_callback(f"FEHLER beim Verschieben von {source_path.name}: {str(e)}")
                break

    def _delete_file(self, source_path, reason):
        """Permanently deletes a file only if allow_permanent_delete is true."""
        if not self.config.get("allow_permanent_delete", False):
            self.log_callback(f"GELOESCHT (geblockt): {source_path.name} ({reason}) – Löschung ist deaktiviert.")
            return

        # Security: never delete inside quarantine or _Bereinigt
        resolved = str(source_path.resolve())
        if self.quarantine_path in resolved:
            self.log_callback(f"SECURITY: Löschung in Quarantäne blockiert: {source_path.name}")
            return
        cleaned_folder = str(Path(self.downloads_path) / "_Bereinigt")
        if cleaned_folder in resolved:
            self.log_callback(f"SECURITY: Löschung in _Bereinigt blockiert: {source_path.name}")
            return

        retries = 5
        for i in range(retries):
            try:
                if not security_utils.is_safe_path(str(source_path), self.downloads_path):
                    self.log_callback(f"SECURITY: Quellpfad {source_path} außerhalb des Downloads-Ordners. Löschung abgebrochen.")
                    return

                if not os.path.exists(source_path):
                    self.log_callback(f"Download-Wächter: Datei {source_path.name} wurde vor dem Löschen entfernt.")
                    return

                os.remove(str(source_path))
                self.log_callback(f"GELOESCHT: {source_path.name}. Grund: {reason}")
                break
            except PermissionError:
                if i < retries - 1:
                    wait_time = 0.5 * (i + 1)
                    self.log_callback(f"Download-Wächter: Datei {source_path.name} blockiert, warte {wait_time}s...")
                    time.sleep(wait_time)
                else:
                    self.log_callback(f"FEHLER: {source_path.name} ist dauerhaft blockiert und konnte nicht gelöscht werden.")
            except Exception as e:
                self.log_callback(f"FEHLER beim Löschen von {source_path.name}: {str(e)}")
                break

    def on_created(self, event):
        if event.is_directory:
            return
        # Security: Verify source path before processing
        if not security_utils.is_safe_path(event.src_path, self.downloads_path):
            self.log_callback(f"SECURITY: Ignoriertes unsicheres Pfad-Symbolic Link / Traversal: {event.src_path}")
            return
        self.process_file(event.src_path)

    def on_moved(self, event):
        if event.is_directory:
            return
        # Security: Verify source and destination paths
        if not security_utils.is_safe_path(event.dest_path, self.downloads_path):
            self.log_callback(f"SECURITY: Ignoriertes unsicheres Ziel-Pfad-Symbolic Link / Traversal: {event.dest_path}")
            return
        if not security_utils.is_safe_path(event.src_path, self.downloads_path):
            self.log_callback(f"SECURITY: Ignoriertes unsicheres Quell-Pfad-Symbolic Link / Traversal: {event.src_path}")
            return
        self.process_file(event.dest_path)


class DownloadWatcher:
    def __init__(self, log_callback, config_path="config.json", config=None, sorter=None):
        self.log_callback = log_callback
        self.config_path = config_path
        self.sorter = sorter
        if config is not None:
            self.config = config
        else:
            self.load_config()
        self.observer = None
        self.enabled = False
        self.downloads_path = str(Path.home() / "Downloads")

    def load_config(self):
        try:
            self.config = security_utils.validate_config(self.config_path)
        except Exception:
            self.config = DEFAULT_CONFIG

    def start(self):
        if self.observer:
            return

        event_handler = DownloadHandler(self.log_callback, self.config_path, self.config, self.sorter)
        self.observer = Observer()
        self.observer.schedule(event_handler, self.downloads_path, recursive=False)
        self.observer.start()
        self.enabled = True

    def stop(self):
        if self.observer:
            self.observer.stop()
            self.observer.join()
            self.observer = None
        self.enabled = False
