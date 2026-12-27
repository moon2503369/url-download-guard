import customtkinter as ctk
import os
import sys
import threading
import json
import ctypes
from datetime import datetime
from pathlib import Path

try:
    from PIL import Image, ImageOps, ImageEnhance, ImageTk
except Exception:
    Image = None
    ImageOps = None
    ImageEnhance = None
    ImageTk = None

# Security: No subprocess import here.
# os.startfile is used for Windows folder opening.

import security_utils
from cleaner import URLCleaner
from watcher import DownloadWatcher
from metadata_stripper import MetadataStripper
from secret_scanner import SecretScanner
from sorter import FileSorter

# Set appearance mode and color theme
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

# Design tokens
COLOR_BG = "#1b1e23"
COLOR_CARD = "#242930"
COLOR_ACCENT = "#3b82f6"
COLOR_GREEN = "#22c55e"
COLOR_GRAY = "#6b7280"
COLOR_RED = "#ef4444"
COLOR_MUTED = "#9aa2ad"

FONT_SECTION = ("Roboto", 20, "bold")
FONT_CARD = ("Roboto", 13)
FONT_SMALL = ("Roboto", 11)


# --- Pfad-Funktion für Frozen / Resources (aus security_utils portiert) ---
def resource_path(rel):
    """Pfad zu gebündelten Ressourcen im Frozen-Modus oder relativ zum Projekt."""
    try:
        if getattr(sys, "frozen", False):
            base = getattr(sys, "_MEIPASS", None) or security_utils.frozen_exe_dir()
            if base:
                return os.path.join(str(base), rel)
    except Exception:
        pass
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), rel)


def find_asset(name: str) -> str:
    """
    Sucht ein Asset an mehreren Orten (Frozen + Entwicklungsmodus).
    Gibt den ersten existierenden Pfad zurück oder einen nicht-existierenden,
    falls nichts gefunden wurde.
    """
    candidates = [
        Path(getattr(sys, "_MEIPASS", "")) / "assets" / name if getattr(sys, "_MEIPASS", None) else None,
        Path(sys.executable).resolve().parent / "_internal" / "assets" / name if getattr(sys, "frozen", False) else None,
        Path(sys.executable).resolve().parent / "assets" / name if getattr(sys, "frozen", False) else None,
        Path(__file__).resolve().parent / "assets" / name,
    ]
    candidates = [c for c in candidates if c is not None]
    for c in candidates:
        try:
            if c.exists():
                return str(c)
        except Exception:
            pass
    return str(candidates[-1]) if candidates else name


# Pfade zu Assets (zur Compile-Zeit / Frozen-Initialisierung)
LOGO_ICO = resource_path("assets/logo.ico")
LOGO_PNG = resource_path("assets/logo_source.png") or resource_path("assets/logo.png")

# Asset-Pfade dynamisch auflösen (wird beim Start neu ausgewertet)
LOGO_ICO_RESOLVED = find_asset("logo.ico")
LOGO_PNG_RESOLVED = find_asset("logo_source.png") or find_asset("logo.png")


class App(ctk.CTk):
    def __init__(self):
        # Windows AppUserModelID für eigene Taskleiste + Fenster-Icon (muss vor Tk-Fenster-Erstellung)
        try:
            if os.name == "nt":
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("URLDownloadGuard.Suite")
        except Exception:
            pass

        super().__init__()

        # Fenster-Icon: ICO über iconbitmap (Windows), Fallback auf PhotoImage
        icon_candidate = LOGO_ICO_RESOLVED if os.path.exists(LOGO_ICO_RESOLVED) else LOGO_ICO
        try:
            if icon_candidate and os.path.exists(icon_candidate):
                self.iconbitmap(icon_candidate)
        except Exception:
            try:
                if Image is not None and ImageTk is not None and icon_candidate and os.path.exists(icon_candidate):
                    img = ImageTk.PhotoImage(Image.open(icon_candidate))
                    self.iconphoto(True, img)
                    self._icon_ref = img  # GC-Schutz
            except Exception:
                pass

        self.title("URL- & Download-Wächter")
        self.geometry("980x680")
        self.minsize(860, 600)
        self.configure(fg_color=COLOR_BG)

        # ---- Data directory (writable) ---------------------------------
        self.data_dir = security_utils.data_dir()
        self.config_path = os.path.join(self.data_dir, "config.json")
        self.example_config_path = security_utils.resource_path("config.example.json")

        # Config: validate, or create from example/defaults
        self.config = security_utils.ensure_config_files(
            self.config_path, self.example_config_path
        )

        # Initialize modules
        self.sorter = FileSorter(self.add_log, None, self.config_path)
        self.url_cleaner = URLCleaner(self.add_log, self.config_path, self.config)
        self.download_watcher = DownloadWatcher(
            self.add_log, self.config_path, self.config, sorter=self.sorter
        )
        self.metadata_stripper = MetadataStripper(self.add_log, None, self.config_path)
        self.secret_scanner = SecretScanner(self.add_log, None, self.config_path)

        # UI state
        self.is_active = True
        self.url_enabled = True
        self.download_enabled = True
        self.sorter_enabled = True
        self.meta_enabled = True
        self.secret_enabled = True

        # Log cache
        self._log_lines = []
        self._log_lock = threading.Lock()

        # Persisted UI state
        self._load_ui_state()

        self.setup_ui()

        # Apply persisted switch states
        self.url_cleaner.enabled = self.url_enabled
        self.sorter.enabled = self.sorter_enabled
        self.metadata_stripper.enabled = self.meta_enabled
        self.secret_scanner.enabled = self.secret_enabled
        if not self.download_enabled:
            self.download_watcher.stop()

        # Start threads
        if self.download_enabled:
            self.download_watcher.start()
        self.url_cleaner.start()

        self.add_log("System gestartet. Wächter sind aktiv.")
        self._log_asset_status()

    # ---------------------------------------------------------------- UI

    def setup_ui(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=0)
        self.grid_rowconfigure(2, weight=1)  # Log-Bereich wächst mit

        self._build_sidebar()
        self._build_content()
        self._build_log_area()


    def _log_asset_status(self):
        logo_ok = os.path.exists(LOGO_ICO_RESOLVED) or os.path.exists(LOGO_PNG_RESOLVED)
        self.add_log(
            f"Assets: logo={'OK' if logo_ok else 'FEHLT'} ({LOGO_ICO_RESOLVED}), "
        )




    def _load_logo_ctkimage(self, path=None):
        """
        Lädt ein Logo als CTkImage aus der .ico-Datei (vorzugsweise) oder PNG-Fallback.
        Gibt None zurück, falls nichts geladen werden konnte.
        """
        path = path or (LOGO_ICO_RESOLVED if os.path.exists(LOGO_ICO_RESOLVED) else LOGO_PNG_RESOLVED)
        if not path or not os.path.exists(path):
            self.add_log(f"WARNUNG: Logo-Datei nicht gefunden unter: {path}")
            return None
        try:
            if Image is not None:
                img = Image.open(path).convert("RGBA")
                resample = getattr(getattr(Image, "Resampling", Image), "LANCZOS", 1)
                img = img.resize((36, 36), resample)
                return ctk.CTkImage(light_image=img, dark_image=img, size=(36, 36))
        except Exception as e:
            self.add_log(f"FEHLER beim Laden des Logos aus {path}: {e}")
        return None

    def _build_sidebar(self):
        self.sidebar = ctk.CTkFrame(self, width=220, corner_radius=0, fg_color=COLOR_CARD)
        self.sidebar.grid(row=0, column=0, rowspan=3, sticky="nsw")
        self.sidebar.grid_propagate(False)

        # --- Sidebar Logo (CTkImage) ---
        self._sidebar_logo_img = self._load_logo_ctkimage(
            LOGO_ICO_RESOLVED if os.path.exists(LOGO_ICO_RESOLVED) else LOGO_PNG_RESOLVED
        )
        if self._sidebar_logo_img is not None:
            logo_label = ctk.CTkLabel(
                self.sidebar,
                image=self._sidebar_logo_img,
                text="",
            )
            logo_label.pack(pady=(14, 6))
        else:
            ctk.CTkLabel(
                self.sidebar,
                text="🛡",
                font=("Roboto", 24, "bold"),
                text_color=COLOR_ACCENT,
            ).pack(pady=(14, 6))

        # Titeltext unter dem Logo
        ctk.CTkLabel(
            self.sidebar,
            text="Wächter",
            font=("Roboto", 20, "bold"),
            text_color=COLOR_ACCENT,
        ).pack(pady=(0, 4))
        ctk.CTkLabel(
            self.sidebar, text="Guard-Suite", font=FONT_SMALL, text_color=COLOR_MUTED
        ).pack(pady=(0, 16))

        # Main toggle
        self.main_toggle_btn = ctk.CTkButton(
            self.sidebar,
            text="Wächter AKTIV",
            fg_color=COLOR_GREEN,
            hover_color="#16a34a",
            height=44,
            font=("Roboto", 14, "bold"),
            command=self.toggle_main_switch
        )
        self.main_toggle_btn.pack(fill="x", padx=16, pady=(0, 18))

        # Status cards
        self.status_frame = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        self.status_frame.pack(fill="x", padx=16)

        self.badge_url = self._make_status_card(self.status_frame, "URL-Wächter", self.url_enabled)
        self.badge_download = self._make_status_card(self.status_frame, "Download-Wächter", self.download_enabled)
        self.badge_sorter = self._make_status_card(self.status_frame, "Sortierer", self.sorter_enabled)
        self.badge_meta = self._make_status_card(self.status_frame, "Metadaten", self.meta_enabled)
        self.badge_secret = self._make_status_card(self.status_frame, "Secret-Scan", self.secret_enabled)

    def _make_status_card(self, parent, title, active):
        card = ctk.CTkFrame(parent, fg_color=COLOR_CARD, corner_radius=8)
        card.pack(fill="x", pady=3)
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(fill="x", padx=10, pady=6)
        lbl = ctk.CTkLabel(inner, text=title, font=FONT_SMALL)
        lbl.grid(row=0, column=0, sticky="w")
        badge = ctk.CTkLabel(
            inner, text="Aktiv" if active else "Aus",
            font=("Roboto", 10, "bold"),
            text_color=COLOR_GREEN if active else COLOR_GRAY,
        )
        badge.grid(row=0, column=1, sticky="e")
        return badge

    def _build_content(self):
        self.content_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.content_frame.grid(row=0, column=1, sticky="nsew", pady=(12, 0))

        # Segmented page switcher
        self.page_switcher = ctk.CTkSegmentedButton(
            self.content_frame,
            values=["Wächter", "Sortierer", "Metadaten", "Secret-Scan"],
            command=self.switch_page,
            font=("Roboto", 13),
        )
        self.page_switcher.grid(row=0, column=0, sticky="ew", padx=15, pady=(0, 6))

        self.pages = {}
        self._page_builders = {
            "Wächter": self.setup_page_guard,
            "Sortierer": self.setup_page_sorter,
            "Metadaten": self.setup_page_meta,
            "Secret-Scan": self.setup_page_secret,
        }

        self.page_container = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        self.page_container.grid(row=1, column=0, sticky="nsew", pady=(0, 10))
        self.page_container.grid_columnconfigure(0, weight=1)

        for name, builder in self._page_builders.items():
            page = ctk.CTkFrame(self.page_container, fg_color="transparent")
            page.grid(row=0, column=0, sticky="nsew")
            builder(page)
            self.pages[name] = page

        self.switch_page("Wächter")

    def switch_page(self, name):
        if name in self.pages:
            self.pages[name].tkraise()

    # ---------------------------------------------------------------- Tabs

    def setup_page_guard(self, parent):
        parent.grid_columnconfigure(0, weight=1)

        self.url_switch = ctk.CTkSwitch(parent, text="URL-Bereinigung an/aus", command=self.update_sub_switches)
        if self.url_enabled:
            self.url_switch.select()
        self.url_switch.grid(row=0, column=0, padx=16, pady=(16, 8), sticky="w")

        self.download_switch = ctk.CTkSwitch(parent, text="Download-Prüfung an/aus", command=self.update_sub_switches)
        if self.download_enabled:
            self.download_switch.select()
        self.download_switch.grid(row=1, column=0, padx=16, pady=(0, 8), sticky="w")

        # --- Aggression level selector ---
        ctk.CTkLabel(parent, text="Schutzstufe Downloads:", font=("Roboto", 12, "bold")).grid(
            row=2, column=0, padx=16, pady=(16, 4), sticky="w"
        )

        self.aggression_var = ctk.StringVar(value=self.config.get("aggression_level", "quarantaene"))
        self.aggression_menu = ctk.CTkSegmentedButton(
            parent,
            values=["quarantaene", "medium", "hard"],
            command=self._on_aggression_change,
            variable=self.aggression_var,
            font=("Roboto", 12),
        )
        self.aggression_menu.grid(row=3, column=0, padx=16, pady=(0, 8), sticky="ew")

        # Criteria hint label
        self._aggression_hint = ctk.CTkLabel(
            parent,
            text=self._aggression_criteria_text(self.aggression_var.get()),
            font=("Roboto", 11),
            text_color=COLOR_MUTED,
            justify="left",
        )
        self._aggression_hint.grid(row=4, column=0, padx=16, pady=(0, 8), sticky="w")

        # --- Permanent delete switch ---
        self.permanent_delete_switch = ctk.CTkSwitch(
            parent,
            text="Endgültig löschen erlauben (0-Byte / verwaiste Temp-Dateien)",
            command=self._on_permanent_delete_change,
        )
        self.permanent_delete_switch.grid(row=5, column=0, padx=16, pady=(8, 8), sticky="w")
        if self.config.get("allow_permanent_delete", False):
            self.permanent_delete_switch.select()

        self.open_quarantine_btn = ctk.CTkButton(
            parent, text="Quarantäne-Ordner öffnen", height=40,
            command=self.open_quarantine
        )
        self.open_quarantine_btn.grid(row=6, column=0, padx=16, pady=(8, 16), sticky="ew")

    def setup_page_sorter(self, parent):
        parent.grid_columnconfigure(0, weight=1)

        info = ctk.CTkLabel(
            parent,
            text="Sortiert Dateien regelbasiert in Kategorien (3D-Assets, Archive, Dokumente, Bilder, Audio/Video).\n"
                 "Verdächtige oder quarantinierte Dateien werden strikt ignoriert.",
            justify="left", font=("Roboto", 12)
        )
        info.grid(row=0, column=0, padx=16, pady=(16, 8), sticky="w")

        self.sorter_switch = ctk.CTkSwitch(parent, text="Auto-Sortierung an/aus", command=self.update_sorter_switch)
        if self.sorter_enabled:
            self.sorter_switch.select()
        self.sorter_switch.grid(row=1, column=0, padx=16, pady=(0, 8), sticky="w")

        btn_frame = ctk.CTkFrame(parent, fg_color="transparent")
        btn_frame.grid(row=2, column=0, padx=16, pady=(8, 8), sticky="ew")
        btn_frame.grid_columnconfigure((0, 1), weight=1)

        self.sort_preview_btn = ctk.CTkButton(
            btn_frame, text="Vorschau (Dry-Run)", height=40,
            fg_color="#0ea5e9", hover_color="#0284c7",
            command=lambda: self.run_sorter(dry_run=True)
        )
        self.sort_preview_btn.grid(row=0, column=0, padx=(0, 6), sticky="ew")

        self.sort_execute_btn = ctk.CTkButton(
            btn_frame, text="Downloads jetzt sortieren", height=38,
            command=lambda: self.run_sorter(dry_run=False)
        )
        self.sort_execute_btn.grid(row=0, column=1, padx=(6, 0), sticky="ew")

    def setup_page_meta(self, parent):
        parent.grid_columnconfigure(0, weight=1)

        info = ctk.CTkLabel(
            parent,
            text="Entfernt EXIF-/Metadaten aus Bildern im Downloads-Ordner.\n"
                 "Bereinigte Kopien landen in _Bereinigt – Originale bleiben unverändert.",
            justify="left", font=("Roboto", 12)
        )
        info.grid(row=0, column=0, padx=16, pady=(16, 8), sticky="w")

        self.meta_switch = ctk.CTkSwitch(parent, text="Metadaten-Bereinigung an/aus", command=self.update_meta_switch)
        if self.meta_enabled:
            self.meta_switch.select()
        self.meta_switch.grid(row=1, column=0, padx=16, pady=(0, 8), sticky="w")

        self.clean_folder_btn = ctk.CTkButton(
            parent, text="Ordner bereinigen", height=40,
            command=self.run_clean_folder
        )
        self.clean_folder_btn.grid(row=2, column=0, padx=16, pady=(8, 16), sticky="ew")

        self.open_stripped_btn = ctk.CTkButton(
            parent, text="_Bereinigt-Ordner öffnen",
            command=self.open_stripped_folder
        )
        self.open_stripped_btn.grid(row=3, column=0, padx=16, pady=(0, 16), sticky="ew")

    def setup_page_secret(self, parent):
        parent.grid_columnconfigure(1, weight=1)

        info = ctk.CTkLabel(
            parent,
            text="Scannt einen wählbaren Projektordner lokal auf typische Secret-Muster.\n"
                 "Treffer erscheinen ausschließlich maskiert im Log – Secret-Inhalte werden nie gespeichert.",
            justify="left", font=("Roboto", 12)
        )
        info.grid(row=0, column=0, columnspan=2, padx=16, pady=(16, 8), sticky="w")

        ctk.CTkLabel(parent, text="Projektordner:").grid(row=1, column=0, padx=16, pady=6, sticky="w")
        self.secret_folder_var = ctk.StringVar(value=str(Path.home() / "Downloads"))
        self.secret_folder_entry = ctk.CTkEntry(parent, textvariable=self.secret_folder_var)
        self.secret_folder_entry.grid(row=1, column=1, padx=8, pady=6, sticky="ew")

        self.secret_browse_btn = ctk.CTkButton(
            parent, text="Ordner wählen...", width=130,
            command=self.browse_secret_folder
        )
        self.secret_browse_btn.grid(row=1, column=2, padx=(8, 16), pady=6, sticky="e")

        self.secret_scan_btn = ctk.CTkButton(
            parent, text="Scan starten", height=40,
            command=self.run_secret_scan
        )
        self.secret_scan_btn.grid(row=2, column=0, columnspan=3, padx=16, pady=(8, 8), sticky="ew")

    # ---------------------------------------------------------------- Logic

    def toggle_main_switch(self):
        self.is_active = not self.is_active
        if self.is_active:
            self.main_toggle_btn.configure(
                text="Wächter AKTIV", fg_color=COLOR_GREEN, hover_color="#16a34a"
            )
            self.update_sub_switches()
            self.add_log("System REAKTIVIERT.")
        else:
            self.main_toggle_btn.configure(
                text="Wächter PAUSIERT", fg_color=COLOR_GRAY, hover_color="#575d66"
            )
            self.url_cleaner.enabled = False
            self.download_watcher.stop()
            self.add_log("System PAUSIERT.")
        self._save_ui_state()
        self._refresh_badges()

    def update_sub_switches(self):
        if not self.is_active:
            return
        self.url_enabled = bool(self.url_switch.get())
        self.download_enabled = bool(self.download_switch.get())
        self.url_cleaner.enabled = self.url_enabled

        if self.download_enabled:
            if not self.download_watcher.enabled:
                self.download_watcher.start()
        else:
            if self.download_watcher.enabled:
                self.download_watcher.stop()

        self.add_log(
            f"Einstellungen aktualisiert: URL-Wächter={'AN' if self.url_enabled else 'AUS'}, "
            f"Download-Wächter={'AN' if self.download_enabled else 'AUS'}"
        )
        self._save_ui_state()
        self._refresh_badges()

    def _refresh_badges(self):
        states = {
            self.badge_url: self.url_enabled,
            self.badge_download: self.download_enabled,
            self.badge_sorter: self.sorter_enabled,
            self.badge_meta: self.meta_enabled,
            self.badge_secret: self.secret_enabled,
        }
        for badge, active in states.items():
            badge.configure(
                text="Aktiv" if active else "Aus",
                text_color=COLOR_GREEN if active else COLOR_GRAY,
            )

    def _aggression_criteria_text(self, level):
        """Human-readable criteria for each aggression level."""
        texts = {
            "quarantaene": (
                "Sanft: Nur eindeutige Doppel-Endungen & Spoofs (z. B. .pdf.exe, .docx.scr)\n"
                "werden in _Quarantaene verschoben. Kein automatisches Löschen."
            ),
            "medium": (
                "Streng: Zusätzlich ausführbare Dateien & Skripte (.exe, .msi, .bat, .cmd,\n"
                ".ps1, .vbs, .js, .lnk, .iso) werden in _Quarantaene verschoben.\n"
                "Endgültiges Löschen nur für 0-Byte-Fragmente (wenn erlaubt)."
            ),
            "hard": (
                "Maximal: Zusätzlich Archive mit möglichem Skript-Risiko & unbekannte\n"
                "Endungen werden geprüft. Verwaiste Temp-Dateien älter als 24h werden erfasst.\n"
                "Endgültiges Löschen nur bei explizitem Erlaubnis-Flag."
            ),
        }
        return texts.get(level, texts["quarantaene"])

    def _on_aggression_change(self, value):
        """Called when the user changes the aggression level in the GUI."""
        new_level = str(value).lower()
        valid = ("quarantaene", "medium", "hard")
        if new_level not in valid:
            new_level = "quarantaene"
        self.config["aggression_level"] = new_level
        self._aggression_hint.configure(text=self._aggression_criteria_text(new_level))
        self.add_log(f"Schutzstufe geändert: {new_level.upper()}")
        self._save_ui_state()

    def _on_permanent_delete_change(self):
        """Called when the user toggles permanent delete."""
        enabled = bool(self.permanent_delete_switch.get())
        self.config["allow_permanent_delete"] = enabled
        self.add_log(
            f"Endgültiges Löschen: {'ERLAUBT' if enabled else 'DEAKTIVIERT'} "
            f"(nur 0-Byte / verwaiste Temp-Dateien)"
        )
        self._save_ui_state()

    def update_sorter_switch(self):
        self.sorter.enabled = bool(self.sorter_switch.get())
        self.sorter_enabled = self.sorter.enabled
        self.add_log(f"Auto-Sortierung: {'AN' if self.sorter.enabled else 'AUS'}")
        self._save_ui_state()

    def run_sorter(self, dry_run=False):
        if not self.is_active:
            self.add_log("Sortierung kann nur bei aktivem Wächter gestartet werden.")
            return
        if not self.sorter.enabled and not dry_run:
            self.add_log("Auto-Sortierung ist deaktiviert.")
            return

        btn = self.sort_preview_btn if dry_run else self.sort_execute_btn
        orig_text = btn.cget("text")
        btn.configure(state="disabled", text="Prüfe..." if dry_run else "Sortiere...")

        t = threading.Thread(target=self._sorter_worker, args=(dry_run, btn, orig_text), daemon=True)
        t.start()

    def _sorter_worker(self, dry_run, btn, orig_text):
        try:
            if not self.is_active:
                self.add_log("Sortierung übersprungen – Wächter ist pausiert.")
                return
            self.sorter.sort_downloads_folder(dry_run=dry_run)
        except Exception as e:
            self.add_log(f"Sortierer Fehler: {e}")
        finally:
            try:
                self.after(0, lambda: btn.configure(state="normal", text=orig_text))
            except Exception:
                pass

    def update_meta_switch(self):
        self.metadata_stripper.enabled = bool(self.meta_switch.get())
        self.meta_enabled = self.metadata_stripper.enabled
        self.add_log(f"Metadaten-Bereinigung: {'AN' if self.meta_enabled else 'AUS'}")
        self._save_ui_state()

    def browse_secret_folder(self):
        from tkinter import filedialog
        folder = filedialog.askdirectory()
        if folder:
            self.secret_folder_var.set(folder)

    def run_secret_scan(self):
        if not self.is_active:
            self.add_log("Secret-Scan kann nur bei aktivem Wächter gestartet werden.")
            return
        folder = self.secret_folder_var.get()
        if not folder:
            self.add_log("Secret-Scan: Bitte einen Projektordner wählen.")
            return

        self.secret_scan_btn.configure(state="disabled", text="Scanne...")
        t = threading.Thread(target=self._secret_scan_worker, args=(folder,), daemon=True)
        t.start()

    def _secret_scan_worker(self, folder):
        try:
            if not self.is_active:
                self.add_log("Secret-Scan übersprungen – Wächter ist pausiert.")
                return
            self.secret_scanner.scan_folder(folder)
        except Exception as e:
            self.add_log(f"Secret-Scan Fehler: {e}")
        finally:
            try:
                self.after(0, lambda: self.secret_scan_btn.configure(state="normal", text="Scan starten"))
            except Exception:
                pass

    def run_clean_folder(self):
        if not self.meta_enabled:
            self.add_log("Metadaten-Bereinigung ist deaktiviert.")
            return
        self.clean_folder_btn.configure(state="disabled", text="Bereinige...")
        t = threading.Thread(target=self._clean_folder_worker, daemon=True)
        t.start()

    def _clean_folder_worker(self):
        try:
            self.metadata_stripper.clean_folder()
        finally:
            try:
                self.after(0, lambda: self.clean_folder_btn.configure(state="normal", text="Ordner bereinigen"))
            except Exception:
                pass

    def open_stripped_folder(self):
        self._open_folder(self.metadata_stripper.output_dir)

    # ---------------- Shared log / helpers ----------------

    def add_log(self, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        line = f"[{timestamp}] {message}\n"
        with self._log_lock:
            self._log_lines.append(line)
            if len(self._log_lines) > 2000:
                del self._log_lines[: -2000]
        try:
            self.after(0, lambda m=line: self._insert_log(m))
        except Exception:
            pass

    def _insert_log(self, line):
        try:
            self.log_box.configure(state="normal")
            self.log_box.insert("end", line)
            self.log_box.see("end")
            self.log_box.configure(state="disabled")
        except Exception:
            pass

    def _build_log_area(self):
        log_header_frame = ctk.CTkFrame(self, fg_color="transparent")
        log_header_frame.grid(row=1, column=1, sticky="ew", padx=20, pady=(0, 6))

        ctk.CTkLabel(
            log_header_frame, text="System-Log",
            font=("Roboto", 14, "bold"), text_color=COLOR_ACCENT
        ).pack(side="left")

        self.log_filter_menu = ctk.CTkOptionMenu(
            log_header_frame,
            values=["Alle", "Warnungen", "Sortierer", "Metadaten", "Secret-Scan"],
            width=140,
            height=28,
            command=self._apply_log_filter,
        )
        self.log_filter_menu.pack(side="left", padx=20)
        self.log_filter_menu.set("Alle")

        export_btn = ctk.CTkButton(
            log_header_frame, text="Export", height=28, width=100,
            fg_color=COLOR_ACCENT, hover_color="#2563eb",
            command=self.export_log
        )
        export_btn.pack(side="right")

        clear_btn = ctk.CTkButton(
            log_header_frame, text="Log leeren", height=28, width=100,
            fg_color=COLOR_CARD, hover_color=COLOR_GRAY,
            command=self.clear_log
        )
        clear_btn.pack(side="right", padx=(0, 6))

        self.log_box = ctk.CTkTextbox(
            self,
            state="disabled",
            height=170,
            wrap="word",
            font=("Consolas", 12),
        )
        self.log_box.grid(row=2, column=1, sticky="nsew", padx=20, pady=(0, 15))

    def _apply_log_filter(self, filter_name):
        with self._log_lock:
            lines = list(self._log_lines)
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        for line in lines:
            if self._line_matches_filter(line, filter_name):
                self.log_box.insert("end", line)
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _line_matches_filter(self, line, filter_name):
        if filter_name == "Alle":
            return True
        if filter_name == "Warnungen":
            return any(w in line for w in ("WARNUNG", "FEHLER", "SECURITY", "SECRET", "Sicherheits"))
        if filter_name == "Sortierer":
            return any(w in line for w in ("SORTIERT", "DRY-RUN", "Sortier"))
        if filter_name == "Metadaten":
            return any(w in line for w in ("Metadaten", "Bereinig"))
        if filter_name == "Secret-Scan":
            return any(w in line for w in ("SECRET", "Secret-Scan"))
        return True

    def export_log(self):
        from tkinter import filedialog
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Textdatei", "*.txt")],
            initialfile=f"wacher-log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(self._log_lines)
            self.add_log(f"Log exportiert: {path}")
        except Exception as e:
            self.add_log(f"Log-Export fehlgeschlagen: {e}")

    def clear_log(self):
        with self._log_lock:
            self._log_lines.clear()
        if hasattr(self, "log_box"):
            self.log_box.configure(state="normal")
            self.log_box.delete("1.0", "end")
            self.log_box.configure(state="disabled")

    def _open_folder(self, path):
        """Opens a folder safely on Windows via os.startfile (no subprocess)."""
        if not os.path.exists(path):
            try:
                os.makedirs(path, exist_ok=True)
            except OSError as e:
                self.add_log(f"Fehler: Konnte Ordner nicht erstellen: {e}")
                return
        if sys.platform == "win32":
            try:
                os.startfile(path)
            except Exception as e:
                self.add_log(f"Fehler: Konnte Ordner nicht öffnen: {e}")
        else:
            self.add_log("Information: Ordner Pfad: " + path)

    def open_quarantine(self):
        downloads_path = Path.home() / "Downloads"
        path = str(downloads_path / self.config.get("quarantine_folder", "_Quarantaene"))

        if not security_utils.is_safe_path(path, str(downloads_path)):
            self.add_log("SECURITY: Quarantäne-Pfad verletzt Sicherheitsbeschränkungen.")
            return

        self._open_folder(path)

    # ---------------- Persistence ----------------

    def _load_ui_state(self):
        try:
            path = os.path.join(self.data_dir, "ui_state.json")
            with open(path, encoding="utf-8") as f:
                saved = json.load(f)
            self.is_active = bool(saved.get("is_active", True))
            self.url_enabled = bool(saved.get("ui_url", True))
            self.download_enabled = bool(saved.get("ui_download", True))
            self.sorter_enabled = bool(saved.get("ui_sorter", True))
            self.meta_enabled = bool(saved.get("ui_meta", True))
            self.secret_enabled = bool(saved.get("ui_secret", True))
        except Exception:
            pass

    def _save_ui_state(self):
        try:
            path = os.path.join(self.data_dir, "ui_state.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "is_active": self.is_active,
                        "ui_url": self.url_enabled,
                        "ui_download": self.download_enabled,
                        "ui_sorter": self.sorter_enabled,
                        "ui_meta": self.meta_enabled,
                        "ui_secret": self.secret_enabled,
                    },
                    f,
                    indent=2,
                )
        except Exception:
            pass

    # ---------------- Shutdown ----------------

    def on_closing(self):
        try:
            self._save_ui_state()
        except Exception:
            pass
        for t in threading.enumerate():
            if t is not threading.current_thread() and t.daemon:
                try:
                    t.join(timeout=1.0)
                except Exception:
                    pass
        try:
            self.url_cleaner.stop()
        except Exception:
            pass
        try:
            self.download_watcher.stop()
        except Exception:
            pass
        self.destroy()


if __name__ == "__main__":
    app = App()
    app.protocol("WM_DELETE_WINDOW", app.on_closing)
    app.mainloop()
