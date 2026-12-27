# URL- & Download-Wächter

Ein schlankes, lokales Windows-Tool mit vier Schutz- und Ordnungsfunktionen unter einer Oberfläche:

1. **URL-Wächter** – entfernt Tracker aus kopierten URLs
2. **Download-Wächter** – quarantänt verdächtige Downloads
3. **Auto-Sortierer** – sortiert unbedenkliche Dateien in Kategorien
4. **Metadaten-Bereinigung** – entfernt EXIF-Daten aus Bildern
5. **Secret-Scan** – findet hinterlassene Secrets im Code

Alle Module laufen lokal, ohne Netzwerkzugriff und ohne Telemetrie.

## Modul-Übersicht

| Modul | Tab in der GUI | Funktion |
| :--- | :--- | :--- |
| `cleaner.py` | Wächter | Überwacht die Zwischenablage, entfernt Tracking-Parameter (`utm_source`, `fbclid`, `gclid` etc.) aus kopierten http/https-URLs und schreibt die bereinigte URL zurück. |
| `watcher.py` | Wächter | Überwacht den Windows-Downloads-Ordner in Echtzeit. Verschiebt Dateien mit verdächtigen Endungen (`.exe`, `.bat`, `.vbs` etc.) oder Doppel-Endungen (`.pdf.exe`) in den Unterordner `_Quarantaene`. Löscht niemals Dateien. Ignoriert temporäre Browser-Dateien (`.crdownload`, `.part`, `.tmp`). |
| `sorter.py` | Sortierer | Sortiert unbedenkliche Dateien regelbasiert in konfigurierbare Unterordner (z. B. 3D-Assets `.fbx`, `.blend`, `.obj` nach `3D_Assets/`, Archive nach `Archive/`, Dokumente nach `Dokumente/`). Dateien in `_Quarantaene` oder mit verdächtigen/doppelten Endungen werden strikt ignoriert. Kollisionsschutz verhindert Überschreiben. In der GUI gibt es einen Schalter "Auto-Sortierung an/aus" und einen **Vorschau-Button (Dry-Run)**. |
| `metadata_stripper.py` | Metadaten | Entfernt EXIF-/Metadaten aus Bildern (JPG, PNG, WebP, TIFF etc.) lokal per Pillow; optionaler Fallback über exiftool (Argumentliste, kein `shell=True`). Bereinigte Kopien landen im Unterordner `_Bereinigt` – Originale bleiben unverändert. Eigener An-/Ausschalter und Button "Ordner bereinigen". |
| `secret_scanner.py` | Secret-Scan | Scannt einen wählbaren Projektordner lokal auf typische Secret-Muster: Private Keys, Bearer-Tokens, AWS/GitHub/GitLab/Slack-Token-Präfixe und `.env`-Treffer. Ignoriert `.git/`, `__pycache__/`, `venv/`, `node_modules/` und Binärdateien. Treffer erscheinen ausschließlich **maskiert** im System-Log – Secret-Inhalte werden nie geloggt oder gespeichert. |
| `security_utils.py` | (kein Tab) | Zentrale Sicherheits-Bibliothek: Validierung von `config.json` (Typen, erlaubte Keys, sichere Defaults) und `is_safe_path()` für Pfad-Traversal- und Symlink-Schutz. Wird von allen Modulen gemeinsam genutzt. |
| `main.py` | – | GUI (CustomTkinter, Dark Mode) mit Tab-Navigation, globalem An-/Ausschalter und gemeinsamem System-Log. |
| `config.json` | – | Laufzeit-Konfiguration (wird automatisch erstellt, wird nicht in Git eingecheckt). |
| `config.example.json` | – | Beispiel-Konfiguration **ohne persönliche Pfade oder Benutzernamen**; als Vorlage kopieren (`config.example.json` → `config.json`). |

## Installation

Stellen Sie sicher, dass Python installiert ist. Installieren Sie die Abhängigkeiten im Projektordner:

```bash
pip install -r requirements.txt
```

Hinweis: Für die Metadaten-Bereinigung wird `Pillow` benötigt und wird über `requirements.txt` automatisch installiert.

## Starten

Starten Sie das Tool mit:

```bash
python main.py
```

## Build (optional)

Um eine Windows-EXE zu erstellen, führen Sie das PowerShell-Skript aus:

```powershell
.\build_exe.ps1
```

Dies erzeugt eine Datei `dist\URL-Download-Waechter.exe` im Projektordner.  
Hinweis:  
- Die erste Ausführung erstellt die `build/`- und `dist/`-Ordner.  
- Die erste Ausführung benötigt eine Internetverbindung, um Abhängigkeiten herunterzuladen.  
- Die EXE ist konsolelos und verwendet Dark-Mode mit CustomTkinter.  
- `config.example.json` muss vor dem ersten Start nach `config.json` kopiert werden.
- Das Tool läuft ohne Netzwerkzugriff und ohne Telemetrie.

## Konfiguration

Die Datei `config.json` wird beim ersten Start automatisch erstellt. Sie können:

*   Die Liste der zu entfernenden Tracking-Parameter anpassen.
*   Die Liste der verdächtigen Dateiendungen erweitern.
*   Zusätzliche Dateiendungen zum Ignorieren hinzufügen.
*   Die Sortier-Regeln (`sorting_rules`) mit eigenen Kategorien und Endungen erweitern.

Die Datei `config.example.json` dient als saubere Vorlage ohne persönliche Daten – kopieren Sie sie nach `config.json` und passen Sie sie an.

## .gitignore-Hinweis (Bereinigung)

Die `.gitignore` schließt lokale und persönliche Daten vom Git-Repository aus:

*   `config.json` – enthält Ihre persönliche Konfiguration; die Beispiel-Datei `config.example.json` wird eingecheckt.
*   `_Quarantaene/`, `_Bereinigt/` – Ihre lokalen Quarantäne- und Bereinigungsordner mit Dateien.
*   `__pycache__/`, `*.pyc` – Python-Cache.
*   `*.log`, `*.tmp`, `*.part`, `*.crdownload` – temporäre Dateien.
*   `.env`, `.venv`, `venv/`, `env/` – virtuelle Umgebungen und lokale Secrets.

**Wichtig:** Falls das Projekt bereits versehentlich mit `config.json` o. ä. committet wurde, entfernen Sie die Datei aus dem Index mit `git rm --cached config.json` und leeren Sie ggf. den Cache (`git gc`). Die Datei bleibt lokal erhalten, wird aber nicht mehr versioniert.

## Privatsphäre & Sicherheit

*   **Kein Netzwerkzugriff**: Das Tool enthält keine Netzwerk-Clients, Updater oder Telemetrie.
*   **Lösch-Schutz**: Es werden niemals Dateien gelöscht – nur verschoben (Quarantäne/Sortierung).
*   **Keine Klartext-Secrets im Log**: Der Secret-Scan zeigt nur maskierte Treffer (Pfad + Zeile + Musterart).
*   **Path-Traversal-Schutz**: Alle Dateioperationen laufen über `security_utils.is_safe_path()`.
*   **Kein `eval`/`exec`/`pickle` und kein `subprocess` mit `shell=True`**.

Ein vollständiger Sicherheitsbericht steht in `SECURITY.md`.

## Grenzen des Tools

Dieses Tool ist ein lokales Hilfsmittel und **kein Ersatz für einen vollständigen Antivirenscanner**. Es erkennt nur heuristisch verdächtige Dateiendungen, scannt keine Dateiinhalte auf Malware und kann gezippte oder verschleierte Malware nicht erkennen.

Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>
