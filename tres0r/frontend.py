"""Kleinigkeiten, die TUI und GUI gemeinsam brauchen (intern).

Alles hier verträgt Werte, die von außen kommen – aus Eingabefeldern, dem Dateisystem
oder einem fremden Container. In der TUI beendete eine unerwartete Ausnahme in einem
Ereignis sonst die ganze Anwendung.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta
from pathlib import Path

from .container import SUFFIX
from .errors import Tres0rError
from .portability import printable


def user_path(text: str) -> Path:
    """Eingetippter Pfad: ohne Leerraum am Rand, ``~`` aufgelöst."""
    text = text.strip()
    if not text:
        raise Tres0rError("Bitte einen Pfad angeben.")
    try:
        return Path(text).expanduser()
    except RuntimeError:  # "~unbekannt/…"
        raise Tres0rError(f"Den Benutzerordner '{text.split(os.sep)[0]}' gibt es hier nicht.") from None


def timestamp(mtime: int) -> str:
    """Änderungszeit zum Anzeigen. ``datetime.fromtimestamp`` scheitert an Jahren nach 9999
    und unter Windows schon an allem vor 1970."""
    try:
        return f"{datetime.fromtimestamp(mtime):%Y-%m-%d %H:%M}"
    except (OverflowError, ValueError, OSError):
        pass
    try:
        return (datetime(1970, 1, 1) + timedelta(seconds=mtime)).isoformat(" ", "minutes") + " UTC"
    except OverflowError:
        return "unbekannt"


def describe_path(path: Path) -> tuple[str, int | None]:
    """(Art, Größe) einer Auswahl im Dateibaum; Größe None bei Ordnern oder wenn unbekannt.
    Die Datei kann inzwischen fehlen oder ein Symlink ins Leere sein."""
    if os.path.isdir(path):
        return "Ordner", None
    try:
        return "Datei", os.stat(path).st_size
    except FileNotFoundError:
        return ("Symlink ohne Ziel" if os.path.islink(path) else "nicht mehr vorhanden"), None
    except OSError as e:
        return f"nicht lesbar ({e.strerror or e})", None


def original_of(path: Path) -> Path | None:
    """Der Name, aus dem ein Container vermutlich entstand: "Projekt.tres0r" -> "Projekt".
    None ohne diese Endung oder wenn davor nichts steht (ein Container namens ".tres0r")."""
    stem = path.name[:-len(SUFFIX)] if path.name.endswith(SUFFIX) else ""
    return path.with_name(stem) if stem else None


def skipped_note(skipped: list[str], shown: int = 5) -> str:
    """Zeilen unter der Erfolgsmeldung, wenn beim Packen etwas ausgelassen wurde (sonst leer).
    Die CLI warnt je Eintrag; in GUI und TUI stand nur "Erfolgreich gepackt"."""
    if not skipped:
        return ""
    lines = [f"Hinweis: {len(skipped)} ausgelassen, weil keine Datei (FIFO, Socket oder Gerät):",
             *(f"  {printable(path)}" for path in skipped[:shown])]
    if len(skipped) > shown:
        lines.append(f"  … und {len(skipped) - shown} weitere")
    return "\n" + "\n".join(lines)
