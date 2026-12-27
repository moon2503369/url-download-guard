import os
import json
import sys
from pathlib import Path
import logging

# Hardened Defaults
DEFAULT_CONFIG = {
    "tracking_parameters": [
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
        "fbclid", "gclid", "igshid", "msclkid", "ref", "mc_cid", "mc_eid"
    ],
    "suspicious_extensions": [
        ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".hta", ".msi", ".exe",
        ".lnk", ".iso"
    ],
    "ignore_extensions": [
        ".crdownload", ".part", ".tmp"
    ],
    "quarantine_folder": "_Quarantaene",
    "aggression_level": "quarantaene",
    "allow_permanent_delete": False,
    "stale_temp_hours": 24,
    "allowlist_names": [],
    "allowlist_extensions": [".pdf", ".docx", ".txt", ".csv", ".xlsx", ".pptx", ".zip"],
}


def frozen_exe_dir():
    """
    Returns the directory of the running executable when frozen (PyInstaller),
    otherwise None. NEVER used for writable user data.
    """
    try:
        if getattr(sys, "frozen", False):
            return str(Path(sys.executable).resolve().parent)
    except Exception:
        pass
    return None


def meipass_dir():
    """
    Returns the PyInstaller bundle dir (sys._MEIPASS) when frozen, else None.
    READ-ONLY resource area for bundled templates (e.g. config.example.json).
    Never write here.
    """
    try:
        if getattr(sys, "frozen", False):
            return str(getattr(sys, "_MEIPASS", None))
    except Exception:
        pass
    return None


def data_dir():
    """
    Writable data directory for config.json, logs, quarantine etc.
    Precedence:
      1. Frozen: next to the .exe (Path(sys.executable).parent) so the app keeps
         its data local and portable; NEVER inside _MEIPASS.
      2. Else: the script/working directory.
    """
    try:
        if getattr(sys, "frozen", False):
            exe_dir = frozen_exe_dir()
            if exe_dir:
                return exe_dir
    except Exception:
        pass
    return str(Path.cwd())


def resource_path(rel):
    """
    Path to a bundled read-only resource (template) inside _MEIPASS when frozen,
    else relative to the project root. For templates only (config.example.json).
    """
    try:
        if getattr(sys, "frozen", False):
            base = getattr(sys, "_MEIPASS", None) or frozen_exe_dir()
            if base:
                return os.path.join(str(base), rel)
    except Exception:
        pass
    return rel


def ensure_config_files(config_path, example_config_path=None):
    """
    Ensures a valid config.json exists at config_path.
    - If config.json exists, validate and return it.
    - If missing but config.example.json exists, copy it.
    - Otherwise fall back to DEFAULT_CONFIG.
    Returns the (validated) config dict.
    """
    try:
        if os.path.exists(config_path):
            return validate_config(config_path)
        # Missing config.json -> copy from example template if available
        if example_config_path and os.path.exists(example_config_path):
            with open(example_config_path, encoding="utf-8") as src, open(config_path, "w", encoding="utf-8") as dst:
                dst.write(src.read())
            return validate_config(config_path)
    except Exception:
        pass
    return DEFAULT_CONFIG.copy()


def validate_config(config_path):
    """Validates config.json and returns a safe config object."""
    try:
        if not os.path.exists(config_path):
            return DEFAULT_CONFIG.copy()

        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        # --- String lists ---
        safe_config = {}
        safe_config["tracking_parameters"] = [
            str(x).lower() for x in data.get("tracking_parameters", DEFAULT_CONFIG["tracking_parameters"])
            if isinstance(x, str)
        ]
        safe_config["suspicious_extensions"] = [
            str(x).lower() if not str(x).startswith(".") else str(x).lower()
            for x in data.get("suspicious_extensions", DEFAULT_CONFIG["suspicious_extensions"])
        ]
        safe_config["ignore_extensions"] = [
            str(x).lower() for x in data.get("ignore_extensions", DEFAULT_CONFIG["ignore_extensions"])
        ]
        safe_config["allowlist_names"] = [
            str(x) for x in data.get("allowlist_names", DEFAULT_CONFIG["allowlist_names"]) if isinstance(x, str)
        ]
        safe_config["allowlist_extensions"] = [
            str(x).lower() if not str(x).startswith(".") else str(x).lower()
            for x in data.get("allowlist_extensions", DEFAULT_CONFIG["allowlist_extensions"])
        ]

        # --- Quarantine folder (must be plain name, no traversal) ---
        q_folder = data.get("quarantine_folder", DEFAULT_CONFIG["quarantine_folder"])
        if isinstance(q_folder, str) and ".." not in q_folder and "/" not in q_folder and "\\" not in q_folder:
            safe_config["quarantine_folder"] = q_folder
        else:
            safe_config["quarantine_folder"] = DEFAULT_CONFIG["quarantine_folder"]

        # --- Aggression level ---
        level = data.get("aggression_level", DEFAULT_CONFIG["aggression_level"])
        valid_levels = ("quarantaene", "medium", "hard")
        if isinstance(level, str) and level.lower() in valid_levels:
            safe_config["aggression_level"] = level.lower()
        else:
            safe_config["aggression_level"] = DEFAULT_CONFIG["aggression_level"]

        # --- allow_permanent_delete (bool) ---
        del_flag = data.get("allow_permanent_delete", DEFAULT_CONFIG["allow_permanent_delete"])
        safe_config["allow_permanent_delete"] = bool(del_flag)

        # --- stale_temp_hours (int, > 0) ---
        stale = data.get("stale_temp_hours", DEFAULT_CONFIG["stale_temp_hours"])
        try:
            stale = int(stale)
            if stale <= 0:
                raise ValueError
        except (TypeError, ValueError):
            stale = DEFAULT_CONFIG["stale_temp_hours"]
        safe_config["stale_temp_hours"] = stale

        return safe_config
    except Exception as e:
        logging.error(f"Config validation error: {e}")
        return DEFAULT_CONFIG.copy()


def is_safe_path(target_path, base_dir):
    """Checks for Path Traversal and Symlinks."""
    try:
        # Check the ORIGINAL path for symlinks BEFORE resolving,
        # because resolve() dereferences symlinks and hides them.
        original = Path(target_path)
        if original.is_symlink():
            return False

        target = original.resolve()
        base = Path(base_dir).resolve()

        # Normalize paths: on Windows, resolve is already case-insensitive,
        # but ensure consistent comparison for case-insensitive filesystems.
        target_str = str(target)
        base_str = str(base)

        # Proper containment check: target must be inside (or equal to) base,
        # not just a prefix match (e.g. Downloads2 should not match Downloads).
        if os.name == "nt":
            # Windows: case-insensitive comparison
            target_parts = Path(target_str).parts
            base_parts = Path(base_str).parts
            if len(target_parts) < len(base_parts):
                return False
            for i, part in enumerate(base_parts):
                if target_parts[i].lower() != part.lower():
                    return False
        else:
            # Unix-like: use is_relative_to if available
            if hasattr(target, "is_relative_to"):
                if not target.is_relative_to(base):
                    return False
            else:
                if not target_str.startswith(base_str + os.sep) and target_str != base_str:
                    return False

        # Check for Symlinks/Reparse Points (Junctions)
        if target.is_symlink():
            return False

        return True
    except Exception:
        return False
