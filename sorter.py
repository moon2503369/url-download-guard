"""
File sorter module for the URL- & Download-Wächter project.

Sorts files into subfolders based on extension rules defined in config.json.
- Ignores files in quarantine (_Quarantaene) and cleaned files (_Bereinigt).
- Ignores suspicious/double extensions and temporary browser files.
- Rule-based category mapping (e.g. 3D assets, archives, documents, images).
- Collision protection (unique name generation instead of overwriting).
- Supports Dry-Run / Preview mode.
- Path traversal and symlink protection via security_utils.
"""
import os
import shutil
import hashlib
import logging
from pathlib import Path

import security_utils

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Default sorting categories if not specified in config.json
DEFAULT_SORTING_RULES = {
    "3D_Assets": [".fbx", ".blend", ".obj", ".stl", ".gltf", ".glb", ".dae"],
    "Archive": [".zip", ".rar", ".7z", ".tar", ".gz", ".bz2"],
    "Dokumente": [".pdf", ".docx", ".doc", ".txt", ".rtf", ".odt", ".xlsx", ".xls", ".pptx", ".csv"],
    "Bilder": [".jpg", ".jpeg", ".png", ".webp", ".gif", ".svg", ".bmp"],
    "Audio_Video": [".mp4", ".mkv", ".avi", ".mov", ".mp3", ".wav", ".flac"],
    "Code_Skripte": [".py", ".js", ".json", ".html", ".css", ".cpp", ".h", ".rs"]
}


class FileSorter:
    """
    Sorts files into categorized subfolders based on configuration rules.
    """

    def __init__(self, log_callback, downloads_path=None, config_path="config.json"):
        self.log_callback = log_callback
        self.config_path = config_path
        self.enabled = True

        if downloads_path is None:
            downloads_path = str(Path.home() / "Downloads")
        self.downloads_path = str(Path(downloads_path))

        self.load_config()

    def load_config(self):
        try:
            self.config = security_utils.validate_config(self.config_path)
            # Load sorting rules from config or fall back to defaults
            with open(self.config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                self.sorting_rules = data.get("sorting_rules", DEFAULT_SORTING_RULES)
        except Exception:
            self.sorting_rules = DEFAULT_SORTING_RULES

    def _get_category(self, ext):
        """Finds the category folder name for a given file extension."""
        ext_lower = ext.lower()
        for category, exts in self.sorting_rules.items():
            if ext_lower in [e.lower() for e in exts]:
                return category
        return None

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

    def sort_file(self, file_path, dry_run=False):
        """
        Sorts a single file if it matches rules and is not restricted.
        Returns (success, message).
        """
        if not self.enabled and not dry_run:
            return False, "Sortierer ist deaktiviert."

        try:
            p = Path(file_path)
            if not p.exists() or p.is_dir():
                return False, "Datei existiert nicht oder ist ein Ordner."

            # Security: check for symlinks and path safety
            if p.is_symlink():
                return False, "SECURITY: Symbolic Link wird ignoriert."
            if not security_utils.is_safe_path(str(p), self.downloads_path):
                return False, "SECURITY: Pfad außerhalb des Downloads-Ordners."

            resolved_path = p.resolve()
            filename = resolved_path.name
            resolved_str = str(resolved_path)

            # 1. Ignore files inside special subfolders (_Quarantaene, _Bereinigt, or any category subfolder)
            parts = resolved_path.parts
            # If the file is directly in downloads (parent matches downloads_path)
            if resolved_path.parent.resolve() != Path(self.downloads_path).resolve():
                # Already in a subfolder, do not re-sort
                return False, "Datei liegt bereits in einem Unterordner."

            # 2. Check against suspicious or ignored extensions
            ext = resolved_path.suffix.lower()
            suspicious = [e.lower() for e in self.config.get("suspicious_extensions", [])]
            ignores = [e.lower() for e in self.config.get("ignore_extensions", [])]

            if ext in suspicious or ext in ignores:
                return False, f"Ignoriert (Verdächtige oder temporäre Endung: {ext})."

            # Check for double extensions like .pdf.exe
            name_parts = filename.lower().split('.')
            if len(name_parts) > 2:
                return False, "Ignoriert (Mögliche Doppel-Endung)."

            # 3. Determine category
            category = self._get_category(ext)
            if not category:
                return False, f"Keine Regel für Endung {ext} gefunden."

            # Target category directory
            target_dir = os.path.join(self.downloads_path, category)

            # Security check on target dir
            if not security_utils.is_safe_path(target_dir, self.downloads_path):
                return False, "SECURITY: Zielordner verlässt den Downloads-Ordner."

            dest_path = self._unique_dest_path(target_dir, filename)
            if dest_path is None:
                return False, "Konnte keinen eindeutigen Zielnamen generieren."

            if dry_run:
                self.log_callback(f"[DRY-RUN] Würde verschieben: {filename} -> {category}/{os.path.basename(dest_path)}")
                return True, f"[DRY-RUN] -> {category}"

            # Execute move
            os.makedirs(target_dir, exist_ok=True)
            shutil.move(str(resolved_path), dest_path)
            self.log_callback(f"SORTIERT: {filename} -> {category}/{os.path.basename(dest_path)}")
            return True, f"Erfolgreich nach {category} verschoben."

        except Exception as e:
            return False, f"Fehler beim Sortieren: {e}"

    def sort_downloads_folder(self, dry_run=False):
        """
        Scans and sorts all eligible files in the root of the Downloads folder.
        Returns number of files sorted.
        """
        if not self.enabled and not dry_run:
            self.log_callback("Auto-Sortierung ist deaktiviert.")
            return 0

        prefix = "[DRY-RUN] " if dry_run else ""
        self.log_callback(f"{prefix}Sortierung gestartet für: {self.downloads_path}")

        processed = 0
        sorted_count = 0
        try:
            for entry in os.listdir(self.downloads_path):
                full_path = os.path.join(self.downloads_path, entry)
                if os.path.isdir(full_path):
                    continue
                success, msg = self.sort_file(full_path, dry_run=dry_run)
                if success:
                    processed += 1
                    if not dry_run:
                        sorted_count += 1
        except Exception as e:
            self.log_callback(f"Fehler beim Durchsuchen des Ordners: {e}")

        self.log_callback(f"{prefix}Sortierung beendet: {processed} Dateien verarbeitet.")
        return sorted_count if not dry_run else processed
