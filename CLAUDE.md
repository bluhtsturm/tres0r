# CLAUDE.md – tres0r

Projektwissen für die Arbeit an diesem Repository. Kommunikation, Oberflächentexte,
Meldungen und Doku sind **deutsch**. Julian (Maintainer) erwartet ehrliche Berichte:
was getestet ist, was nicht, und Funde offen benennen.

## Was tres0r ist

Verschlüsselte Container für Dateien/Ordner/Datenströme: Argon2id + ChaCha20-Poly1305
(STREAM, 64-KiB-Chunks), bis zu 16 Keyslots, Ed25519-Signaturen, tar mit
Inhaltsverzeichnis, optional zstd. CLI, TUI (Textual), GUI (PySide6). Stand:
1.3.4 (`pyproject.toml`), Lizenz MIT. Paketname auf PyPI: `tres0r-crypt` (`tres0r`
lehnt PyPI als zu ähnlich zu `tresor` ab) – Import und Befehl bleiben `tres0r`.

## Aufbau

| Modul | Aufgabe |
|---|---|
| `container.py` | Kern-API: create/append/extract/verify/list/diff/salvage/repair/upgrade, Schlüsselverwaltung, `_NameGuard` (Entpack-Sicherheit), `_open_segments` |
| `header2.py` / `header.py` | Format v2 (Keyslots Typ 1–7, Header-MAC mit Key-Commitment) / v1 (nur lesen) |
| `stream.py` | ChaCha20-Poly1305-STREAM (`EncryptingWriter`, `DecryptingReader`) |
| `payload.py` | Blockrahmung, zstd-Frames, Index, wahlfreier Zugriff, `Prefetcher` |
| `segments.py` | angehängte Segmente: Tabelle am Ende, Journal, `Window` |
| `volumes.py` | `--split` (Teilesätze lesen/schreiben) |
| `locking.py` | Sperre gegen gleichzeitiges Ändern (`.NAME.tres0r-lock`) |
| `sign.py`, `keys.py`, `shamir.py`, `hwtoken.py` | Signaturen, Schlüssel/Identitäten/Keyfiles, Schwellwert (GF(2⁸)), FIDO2 (hmac-secret) |
| `kdf.py`, `workers.py`, `progress.py` | Argon2-Stufen und `calibrate`, Hash-Worker/Threads, Fortschritt + `CancelToken` |
| `mount.py` | FUSE (`ContainerFS` ohne FUSE testbar) |
| `cli.py`, `tui.py`, `gui.py` | Oberflächen – bauen nur auf der öffentlichen API auf |
| `frontend.py`, `portability.py` | gemeinsame Helfer von TUI/GUI (Pfade, Zeiten, Auswahl) / Namen: Portabilität, `printable` |
| `docgen.py` | erzeugt `man/`, `completions/`, `API.md` aus Parser bzw. Code |
| `pwgen.py` | **Julians unverändertes Original** – nie ändern (Test mit SHA-256); Anpassungen in `passgen.py` |

Öffentliche API: `tres0r.__all__` plus `keys`, `shamir`, `progress`, `errors`,
`passgen`, `hwtoken`, `mount` (`docgen.PUBLIC_MODULES`). Alles andere intern.

## Verbindliche Regeln

* **Format eingefroren** (`FORMAT.md`, Spezifikation 1.0, Abschnitt 13): nur neue Werte
  (Slot-Typen, Flag-Bits …). Jede Formatänderung = Spezifikation + Referenz-Leser
  (`tests/reference_decoder.py`, importiert nichts aus tres0r und rechnet bewusst
  anders) + Testvektor. Reproduzierbare Vektoren ändern sich nie.
* **API eingefroren:** `tests/api_surface.json`; Änderung nur bewusst mit
  `python tests/api_surface.py --update`. Jeder öffentliche Parameter dokumentiert
  (Docstring oder `docgen.PARAMETERS`).
* **Erzeugte Dateien** nach CLI-/API-Änderungen: `python -m tres0r.docgen`.
* **Sicherheit beim Entpacken:** alles über `_NameGuard`; erst in einen Staging-Ordner,
  Signatur prüfen, dann verschieben. Text von außen in TUI (`rich.markup.escape`) und
  GUI (reiner Text) nie als Markup.
* **Jeder Fund** (Fuzzing, Test, Bildschirmfoto) bekommt einen Regressionstest.
* **Branch-Schutz:** `main` nimmt nur PRs an; ein Ruleset (Settings → Rules) verlangt
  alle 9 CI-Checks unter ihren **Jobnamen** aus `ci.yml`. Wer einen Job umbenennt oder
  hinzufügt, passt das Ruleset mit an – sonst wartet jede PR auf einen Check, der nie
  kommt („Expected – Waiting for status to be reported“).

## Befehle

```bash
pip install -e ".[dev,zstd,tui,gui,fido2,mount]" pyflakes
python -m pytest -q                              # ~1 min
TRES0R_TEST_CPUS=4 python -m pytest -q           # Mehrkern-Pfade (täuscht os.cpu_count vor)
python -m pytest -q -n 4                         # mit pytest-xdist auf 4 Kernen ~20 s
QT_QPA_PLATFORM=offscreen python -m pytest tests/test_gui.py
HYPOTHESIS_PROFILE=fuzz python -m pytest tests/test_properties.py
python -m pyflakes $(git ls-files '*.py' | grep -v '^tres0r/pwgen.py$')
python fuzz/make_seeds.py && python fuzz/fuzz_container.py fuzz/corpus/container -max_total_time=300 -max_len=20000
python -m tres0r.docgen && python tests/api_surface.py
```

Test-Helfer: `tests/conftest.py` (`FAST`-KDF, `sample_tree`, `write_raw_container(_v2)`
mit eigenem Index, Prüfung auf hängende Threads nach jedem Test),
`tests/soft_token.py` (Software-FIDO2-Token mit hmac-secret und PIN).

## Stolperfallen (alle schon einmal passiert)

* **GIL:** `hashlib` und zstd (beide Backends) geben ihn frei, ChaCha20-Poly1305 aus
  `cryptography` kaum → Threads fürs Hashen/Dekomprimieren, nicht fürs Verschlüsseln.
* **tarfile:** großer `bufsize` im Lese-Stream-Modus macht es *langsamer*
  (Puffer wird bei jedem kleinen read umkopiert); nur `copybufsize` beim Schreiben groß.
* **tarfile `data_filter`** lässt `a/../b` zu (bleibt im Ziel) → `_NameGuard` lehnt `..` ab.
* **tarfile-Rückfall bei Links:** Kann das Ziel keinen Link anlegen (FAT/exFAT, Windows
  ohne Symlink-Recht), filtert tarfile das Link-Ziel erneut und liest es nochmals aus dem
  Archiv – im Datenstrom unmöglich, und `_NameGuard` hielt es für eine Kollision. Deshalb
  legt `_NameGuard` Links selbst an (Kopie als Rückfall, Hinweis über `finish()`).
  Testen: `os.link`/`os.symlink` per monkeypatch scheitern lassen.
* **`shutil.rmtree`** ist bis Python 3.12 rekursiv: ~1000 Ebenen → `RecursionError`, auch
  mit `ignore_errors` → im Kern `container._rmtree`. Ältere Pythons lokal: `uv venv -p 3.10`.
  Die CI nutzt unter macOS/Windows 3.12.10 – mit älterem `tarfile` (Linkziele nicht
  vereinfacht, kein `ALLOW_MISSING`) → `uv venv -p 3.12.10`.
* **stdin:** `sys.stdin.readline()` puffert bis zu 8 KiB – liefert stdin Daten, darf kein
  Passwort von dort kommen (`cli._stdin_is_data`), sonst fehlen sie still.
* **Textdateien des Benutzers** über `portability.read_text` lesen – sonst fehlt bei falscher Kodierung der
  Dateiname in der Meldung.
* **Namen anzeigen:** Dateinamen dürfen ESC und Zeilenumbrüche enthalten, Rich/Textual reichen
  sie roh durch → CLI und GUI `printable` (Tooltips zusätzlich `html.escape`), TUI `_name`/`escape` (das eigene aus `tui.py`, nicht Richs).
* **Journal (`segments.read_journal`)** immer mit `header` lesen: Ohne ihn gilt ein
  liegengebliebenes Journal auch für einen neuen Container gleichen Namens.
* **Teilesätze (`volumes.py`):** Die Endung beweist nichts – „Bericht.2024“ neben „Bericht“ ist
  eine fremde Datei. Löschen, Auslassen und Überschreiben nur nach `own_parts` (Kennung in
  Teil 1, gleiche Größen), nie nach dem Namen. Ein Satz wird nur als Ganzes ersetzt (`_swap_in`)
  – mit Journal `.NAME.tres0r-swap`. Es gilt nur, wenn an jedem Platz eine Datei liegt, deren
  Fingerabdruck es kennt (`_Swap.state`); sonst ersetzte ein altes Journal etwas Neueres.
* **`_atomic_output`:** Entsteht kein Container (Entschlüsseltes, Identitäten), `plain=True` – sonst
  gelten die Regeln für Teilesätze, und Nachbardateien geraten in Gefahr.
* **Gleichzeitig ändern:** Jede Funktion, die einen vorhandenen Container ändert, braucht
  `@locking.exclusively` bzw. `with locking.exclusive(…)` um *alles* vom Lesen des Kopfs bis zum Ersetzen –
  dazwischen liegen Sekunden Argon2. Nicht verschachteln (sperrt sich selbst aus). Zweite Sicherung ohne
  Sperre: `_unchanged`/Kopfvergleich vor dem Speichern (`CHANGED`).
* **ACLs/Attribute** erst setzen, wenn alles zusammengeführt ist (innen zuerst, ACLs zuletzt); Ordner ohne
  Schreibrecht verschiebt nur `_move`. Als root fällt davon nichts auf → als gewöhnlicher Benutzer testen.
* **Quellen:** Ausdrücklich Gewähltes nie still auslassen (`_refuse_output_as_source`). Fehlendes im
  Backup ist schlimmer als ein Abbruch – auch bei Lesefehlern von Attributen.
* **An Ort und Stelle ändern:** `_real_file` (Symlinks!) und `_rewrite_header`/`_atomic_output`
  mit `like=` (Rechte), nie `atomic_output` direkt.
* **`Path.is_file()`** wirft ohne Suchrecht, `expanduser()` bei `~unbekannt`,
  `datetime.fromtimestamp` nach 9999 (Windows: vor 1970) – in Textual beendet das die App →
  `frontend.py`.
* **Einmalige Geheimnisse (Anteile):** Ziel prüfen, *bevor* der Container entsteht, und direkt
  danach ausgeben – vor jeder Ausgabe, die scheitern kann.
* **`passgen.Secret`:** `str()` ist absichtlich geschwärzt – immer `.value`.
* **Passphrasen/Anteile anzeigen:** nie abschneiden, nie nach `-` umbrechen lassen.
  Vorschläge (bis 40 Wörter/128 Zeichen) über `passgen._display_lines`: nur zwischen
  Wörtern, das `-` beginnt die Folgezeile; GUI `SecretView` kopiert ohne Umbrüche, TUI
  bricht bei Größenänderung neu um. Rich bricht Text ohne Leerzeichen sonst an
  beliebiger Stelle um (auch mitten im Wort). Anteile in Vierergruppen.
* **python-fido2 2.x:** Erweiterungsergebnisse sind base64url-Text (`websafe_decode`);
  vor jedem getAssertion eine Vorabanfrage mit `up=False`; PIN nur beim Registrieren.
* **Textual:** Klicks ~0,2 s nach einem Klick auf denselben Knopf werden ignoriert
  (Tests: pausieren); versteckte Eingabefelder fangen Fokus/Tasten → `disabled`;
  `Screen` hat eigene Attribute (`task` …) – eigene Namen eindeutig wählen.
  Tests: Ein Fenster liegt oben, bevor `compose` lief (`showing` wartet auf
  `is_mounted`); den Rückruf eines geschlossenen Fensters reiht `dismiss` per `call_next`
  ein – auf dessen Wirkung warten (`shows_text`), nicht nur auf den Bildschirm darunter.
  Eigene IDs nicht wie Kinder von Textual-Widgets benennen: `#bar` traf auch den Balken
  *in* `ProgressBar`, sein Rand schob ihn unsichtbar weg. `Horizontal` ist `1fr` hoch
  (Fenster bis zum Rand) → in Fenstern `height: auto`. Textual-CSS lehnt `0` bei
  Ganzzahl-Eigenschaften ab (`line-pad: 0` → Parse-Fehler beim Start). Standard-Fokus eines
  Knopfs ist invertierte Schrift, die Scrollleisten-Spur schwarz – beides wirkte unter
  macOS wie ein Fehler, `Tres0rApp.CSS` setzt es anders. App-Tasten gelten nicht in
  `ModalScreen`s (nur `priority`-Tasten wie Strg+Q); Tasten, die ein fokussiertes `Input`
  als Zeichen nimmt (`q`, `h`, `?`), gelten dort nicht, und die Fußzeile zeigt je Aktion
  nur die erste nutzbare Taste (so erscheint `F1` statt `?`). Die Fußzeile schneidet
  rechts ab: Test bei 80 Spalten.
* **Qt:** `QLabel` deutet Text als HTML → `setTextFormat(Qt.PlainText)`;
  `adjustSize()` vergrößert sichtbare Dialoge nicht zuverlässig. Umbrechende Labels
  bekommen im Formular die Höhe ihrer *schmalen* Wunschbreite → Höhe nach dem Layout
  selbst setzen; vor `sizeHint()` des Fensters die innere Ebene zuerst `activate()`,
  sonst ist die Wunschhöhe veraltet (Dialog zu niedrig, Knöpfe verdecken Inhalt).
  Schrift nie per Name („monospace“ gibt es unter macOS nicht – Qt sucht teuer Ersatz und
  warnt), sondern `QFontDatabase.systemFont(FixedFont)`. Tastenkürzel in Texten per
  `QKeySequence.toString(NativeText)` (unter macOS ⌘ statt Strg); `QKeySequence.Quit` ist
  unter Windows leer.
  Objekte, die Qt übernimmt (etwa `QMimeData` aus `createMimeDataFromSelection`), nie in
  Python erzeugen, sondern das von `super()` anpassen – sonst Doppelfreigabe beim
  Prozessende: Segmentation fault *nach* bestandenen Tests. Deshalb bei pytest den
  Exit-Code prüfen, nicht nur die letzte Zeile (`| tail` verdeckt ihn).
* **Tests mit Import-Sperren:** `from . import x` prüft zuerst das Paket-Attribut, dann
  `sys.modules` – beides sperren. Dateinamen können kein `/` enthalten (Markup-Tests
  mit öffnenden Tags).
* **API-Schnappschuss/Doku:** Speicheradressen und `typing`-Darstellungen sind nicht
  stabil über Python-Versionen → normalisieren. groff warnt bei UTF-8 nicht immer →
  Manpage komplett als ASCII-Escapes.
* **argparse** spricht englisch („usage:“, Fehlermeldungen) und beendet Bedienfehler mit
  Exit 2 = bei tres0r „falsches Passwort“ → `cli._Parser` (Deutsch, Exit 1); docgen
  streicht „Aufruf:“ aus der Manpage-Zeile.
* **Header an Ort und Stelle** umschreiben (Anhängen) nur bei gleicher Länge (`with_flags`).
* Die Sandbox, in der tres0r entstand, hatte **einen Kern**: Mehrkern-Gewinne sind
  dort nicht gemessen – auf echter Hardware mit `tres0r bench --throughput` prüfen.

## Offen

* macOS: FUSE ungetestet (die CI-Jobs dort laufen ohne GUI und FUSE). GUI und TUI hat ein
  macOS-Nutzer unter Tahoe 26.7 bedient (Rückmeldung über Julian): 1.2.0 lief, die Befunde
  daraus (Schriftwarnung, Fokus-Knopf, Scrollleiste, unsichtbarer Fortschrittsbalken) sind
  in 1.3.0 behoben, und die Änderungen aus 1.3.0 wurden dort als funktionierend bestätigt.
  Unter Windows und Linux sind Erfolgsmeldungen und Hilfe/Beenden aus 1.3.0 nur automatisch
  getestet. `mount` ist nur für Linux und macOS vorgesehen.
* 1.3.1: Entpacken auf Ziele ohne Links (Kopie statt Link, Hinweis in CLI/TUI/GUI) ist nur
  simuliert (`os.link`/`os.symlink` per monkeypatch), nicht unter echtem Windows ohne
  Symlink-Recht bzw. auf FAT/exFAT geprüft; der `rmtree`-Ersatz vor Python 3.13 lief unter
  3.10 und 3.12 (Linux), nicht unter Windows.
* 1.3.2: nur automatisch getestet. Besitzer übernehmen nach `sudo tres0r passwd` per monkeypatch,
  voller Datenträger über `RLIMIT_FSIZE`, Stromausfall durch Abbruch an jedem Schreibpunkt simuliert.
* 1.3.3 (Review-Funde): nur automatisch getestet. Gesperrte Dateien beim Austausch eines
  Teilesatzes per monkeypatch, nicht mit einem echten Windows-Programm, das eine Datei offen hält.
* 1.3.4: Stromausfall beim Austausch eines Teilesatzes ist simuliert (Abbruch an jeder Stelle,
  dazu gut 700 echte Prozesse mit SIGKILL unter Linux), nicht mit echtem Stromausfall geprüft.
* Unveröffentlicht (Durchgang nach 1.3.4): nur automatisch getestet, das gleichzeitige Ändern mit echten
  Prozessen (Linux, einige Hundert Läufe). Nicht geprüft: Netzlaufwerke (NFS/SMB) mit und ohne Sperren,
  Drag & Drop auf einem echten Desktop, der Lesefehler in `mount` (simuliert).
* GUI auf echten Desktops: Julian hat sie von Hand ausprobiert – 1.0 unter Debian 13
  (seine Befunde → 1.1.0) und 1.0.1 von PyPI unter Windows Server 2025, beides lief.
  Nicht gezielt geprüft: X11/Wayland, Themes, HiDPI, Drag & Drop, Dateidialoge.
  Von Hand bestätigt hat Julian außerdem aus 1.1.0 die Datenleck-Warnung, „Passwort
  vorschlagen“ und den Abbruch mit Esc, aus 1.2.0 die Längenwahl: Die GUI kopiert 40
  Wörter als eine Zeile; die TUI bricht sie korrekt um, zeigt den Hinweis unter 80 Bit
  und lehnt 41 Wörter mit der Meldung der CLI ab.
* FIDO2 mit echter Hardware (YubiKey o. Ä.) inkl. PIN.
* Gewinn des Hintergrund-Dekodierers auf Mehrkern-Rechnern messen (`verify (zstd)`).
* Später: Post-Quanten-Empfänger (Slot-Typ 4, reserviert), paralleles Dekomprimieren
  mehrerer Frames, externes Audit.
