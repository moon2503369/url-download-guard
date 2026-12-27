import os
import sys
import json
import shutil
import hashlib
import logging
import subprocess
from pathlib import Path

import security_utils

# Configure module-specific logger
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Supported image extensions for metadata stripping
IMAGE_EXTENSIONS = [".jpg", ".jpeg", ".png", ".webp", ".tiff", ".bmp", ".heic", ".avif"]

# Optional dependency: Pillow (import lazily / tolerate missing)
try:
    from PIL import Image, ImageOps
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False
    logger.warning("Pillow not available. Falling back to exiftool if present.")


class MetadataStripper:
    """
    Strips EXIF/metadata from images locally.
    Writes cleaned copies to a '_Bereinigt' subfolder without touching originals.
    Supports exiftool via argument list (no shell=True) if Pillow is unavailable.
    No network access. No telemetry.
    """

    def __init__(self, log_callback, base_dir=None, config_path="config.json"):
        self.log_callback = log_callback
        self.config_path = config_path
        self.enabled = True
        self.stripped_folder_name = "_Bereinigt"

        if base_dir is None:
            base_dir = str(Path.home() / "Downloads")
        self.base_dir = str(Path(base_dir))

        # Output folder for cleaned files (inside base dir)
        self.output_dir = os.path.join(self.base_dir, self.stripped_folder_name)

        self.load_config()

    def load_config(self):
        try:
            self.config = security_utils.validate_config(self.config_path)
        except Exception:
            self.config = {}

    def _ensure_output_dir(self):
        """Creates the output folder safely inside base dir."""
        try:
            if not security_utils.is_safe_path(self.output_dir, self.base_dir):
                self.log_callback("SECURITY: Ausgabeordner _Bereinigt verlässt den Basisordner.")
                return False
            os.makedirs(self.output_dir, exist_ok=True)
            return True
        except OSError as e:
            self.log_callback(f"Fehler beim Erstellen des Ausgabeordners: {e}")
            return False

    def _find_exiftool(self):
        """Locates exiftool in PATH without executing anything."""
        return shutil.which("exiftool")

    def _unique_dest_path(self, filename):
        """Builds a non-existing destination path inside output_dir (no overwrite)."""
        dest = os.path.join(self.output_dir, filename)
        counter = 0
        name, ext = os.path.splitext(filename)
        while os.path.exists(dest):
            hash_suffix = hashlib.sha256(f"{filename}_{counter}".encode()).hexdigest()[:6]
            dest = os.path.join(self.output_dir, f"{name}_{hash_suffix}{ext}")
            counter += 1
            if counter > 20:
                return None
        return dest

    def _strip_with_pillow(self, resolved_path, dest_path):
        """
        Re-encodes the image pixel data into a fresh image, dropping EXIF/ICC/XMP/etc.
        Applies EXIF orientation first so the picture is not rotated after stripping.
        Returns True on success, raises on failure.
        """
        with Image.open(resolved_path) as img:
            img.load()
            fmt = img.format or "PNG"

            # Formats Pillow cannot re-encode reliably -> let exiftool handle them
            if fmt.upper() in ("HEIC", "AVIF", "HEIF"):
                raise RuntimeError(f"Format {fmt} wird von Pillow nicht unterstützt.")

            # Apply EXIF orientation to pixel data, then discard the tag
            img = ImageOps.exif_transpose(img)

            # Build a brand-new image from raw pixels: no info dict / EXIF / ICC attached
            clean = Image.frombytes(img.mode, img.size, img.tobytes())

            save_kwargs = {}
            if fmt.upper() in ("JPEG", "JPG"):
                if clean.mode not in ("L", "RGB", "CMYK"):
                    clean = clean.convert("RGB")
                save_kwargs["quality"] = 95
            elif fmt.upper() == "PNG" and clean.mode not in ("1", "L", "LA", "P", "RGB", "RGBA", "I", "I;16"):
                clean = clean.convert("RGBA")

            clean.save(dest_path, format=fmt, **save_kwargs)

    def _strip_with_exiftool(self, resolved_path, dest_path):
        """Runs exiftool via argument list (no shell). Returns (ok, message)."""
        exiftool = self._find_exiftool()
        if not exiftool:
            return False, "exiftool nicht im PATH."
        try:
            # Argument list, no shell=True. -o writes a copy; original stays untouched.
            result = subprocess.run(
                [exiftool, "-all=", "-o", dest_path, str(resolved_path)],
                capture_output=True,
                text=True,
                timeout=60,
                shell=False,
            )
        except Exception as e:
            return False, f"exiftool-Aufruf fehlgeschlagen: {e}"

        if result.returncode == 0 and os.path.exists(dest_path):
            return True, "Erfolgreich bereinigt (exiftool)."
        err = (result.stderr or result.stdout or "").strip()[:200]
        # Clean up a possible partial output file
        try:
            if os.path.exists(dest_path):
                os.remove(dest_path)
        except OSError:
            pass
        return False, f"exiftool fehlgeschlagen: {err}"

    def strip_file_metadata(self, file_path):
        """
        Strips metadata from a single image file.
        Returns (success, cleaned_path or None, message).
        """
        try:
            p = Path(file_path)
            if not p.exists():
                return False, None, "Datei existiert nicht."

            # Security: symlink check BEFORE resolve
            if p.is_symlink():
                return False, None, "SECURITY: Symbolic Link wird ignoriert."
            if not security_utils.is_safe_path(str(p), self.base_dir):
                return False, None, "SECURITY: Pfad außerhalb des Basisordners."

            resolved_path = p.resolve()
            filename = resolved_path.name
            ext = resolved_path.suffix.lower()

            if ext not in IMAGE_EXTENSIONS:
                return False, None, f"Kein unterstütztes Bildformat ({ext})."

            dest_path = self._unique_dest_path(filename)
            if dest_path is None:
                return False, None, "Konnte eindeutigen Dateinamen nicht generieren."

            if not security_utils.is_safe_path(dest_path, self.output_dir):
                return False, None, "SECURITY: Zielpfad verlässt den Ausgabeordner."

            if PIL_AVAILABLE:
                try:
                    self._strip_with_pillow(resolved_path, dest_path)
                    self.log_callback(f"Metadaten entfernt: {filename} (Pillow) -> _Bereinigt")
                    return True, dest_path, "Erfolgreich bereinigt (Pillow)."
                except Exception as e:
                    self.log_callback(f"Pillow konnte {filename} nicht bereinigen: {e}")
                    # Fall through to exiftool if available
            else:
                self.log_callback("Pillow nicht verfügbar – versuche exiftool-Fallback.")

            ok, msg = self._strip_with_exiftool(resolved_path, dest_path)
            if ok:
                self.log_callback(f"Metadaten entfernt: {filename} (exiftool) -> _Bereinigt")
                return True, dest_path, msg

            if not PIL_AVAILABLE:
                return False, None, f"Pillow nicht installiert und {msg} Optional: 'pip install Pillow' oder exiftool installieren."
            return False, None, msg

        except Exception as e:
            return False, None, f"Unerwarteter Fehler: {e}"

    def clean_folder(self, folder_path=None):
        """
        Cleans all supported images in a folder (default: base_dir).
        Returns number of files cleaned.
        """
        if not self.enabled:
            self.log_callback("Metadaten-Bereinigung ist deaktiviert.")
            return 0

        target = folder_path if folder_path else self.base_dir
        try:
            tp = Path(target)
            if not tp.exists():
                self.log_callback(f"Ordner nicht gefunden: {target}")
                return 0
            if tp.is_symlink():
                self.log_callback("SECURITY: Symbolic Link wird ignoriert.")
                return 0
            if not security_utils.is_safe_path(str(tp), self.base_dir):
                self.log_callback("SECURITY: Pfad außerhalb des Basisordners.")
                return 0
        except Exception as e:
            self.log_callback(f"Fehler beim Prüfen des Ordners: {e}")
            return 0

        if not self._ensure_output_dir():
            return 0

        processed = 0
        cleaned_count = 0
        try:
            for entry in sorted(os.listdir(target)):
                full_path = os.path.join(target, str(entry))
                if os.path.isdir(full_path) or os.path.islink(full_path):
                    continue
                ext = os.path.splitext(str(entry))[1].lower()
                if ext in IMAGE_EXTENSIONS:
                    processed += 1
                    success, dest, msg = self.strip_file_metadata(full_path)
                    if success:
                        cleaned_count += 1
                    else:
                        self.log_callback(f"Übersprungen: {entry} -> {msg}")
        except Exception as e:
            self.log_callback(f"Fehler beim Durchsuchen des Ordners: {e}")

        self.log_callback(f"Ordner bereinigt: {processed} Bild(er) verarbeitet, {cleaned_count} bereinigt.")
        return cleaned_count
