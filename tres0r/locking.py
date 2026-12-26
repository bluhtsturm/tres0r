"""Sperre gegen gleichzeitiges Ändern eines Containers (intern).

Alles, was einen Container an Ort und Stelle ändert, liest ihn, leitet einen Schlüssel ab (das
dauert Sekunden) und schreibt dann. Zwei solche Vorgänge zugleich – ein Backup-Skript, das sich
selbst überholt, zwei Fenster – meldeten beide Erfolg, und danach fehlte eine Änderung oder der
Container war zerstört (Fund per Versuch mit zwei Prozessen).

Gesperrt wird eine leere Datei ``.NAME.tres0r-lock`` neben dem Container, nicht er selbst: Er wird
beim Ändern oft durch eine neue Datei ersetzt, und Windows ersetzt nichts, was noch offen ist. Die
Sperre gehört dem Betriebssystem und endet mit dem Prozess – eine nach einem Absturz liegengebliebene
Datei sperrt nichts. Kennt das Dateisystem keine Sperren, geht es ohne weiter.
"""
from __future__ import annotations

import errno
import os
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
from typing import Callable, Iterator

from . import volumes
from .errors import Tres0rError

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
try:
    import msvcrt
except ImportError:
    msvcrt = None

BUSY = ("wird gerade von einem anderen tres0r-Vorgang geändert – bitte warten, bis er fertig ist, "
        "und es dann noch einmal versuchen.")
# So melden flock (EWOULDBLOCK) und msvcrt.locking (EACCES, EDEADLOCK), dass jemand anders sperrt
_HELD = {errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES, getattr(errno, "EDEADLOCK", errno.EDEADLK)}


def lock_path(container: str | os.PathLike[str]) -> Path:
    """Eine Sperrdatei je Container – gleich, ob er über einen Symlink, seinen Namen oder einen
    seiner Teile genannt wird."""
    path = Path(container)
    if os.path.islink(path):
        path = Path(os.path.realpath(path))
    path = volumes.base_of(path) or path
    return path.with_name(f".{path.name}.tres0r-lock")


def _lock(fd: int) -> bool:
    """Sperre nehmen, ohne zu warten. False: Hier gibt es keine (Dateisystem oder Plattform)."""
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        elif msvcrt is not None:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            return False
    except OSError as e:
        if e.errno in _HELD:
            raise BlockingIOError(e.errno, "gesperrt") from None
        return False
    return True


def _open(path: Path, create: bool) -> int | None:
    flags = getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        # 0666 (abzüglich umask): Legt sie nach einem Absturz jemand anders ab, muss man sie öffnen können
        return os.open(path, os.O_RDWR | flags | (os.O_CREAT if create else 0), 0o666)
    except OSError:
        pass
    try:
        return os.open(path, os.O_RDONLY | flags)  # Datei eines anderen Benutzers: Lesen genügt für flock
    except OSError:
        return None  # Ordner fehlt oder ist schreibgeschützt – das meldet der Vorgang selbst


def _current(fd: int, path: Path) -> bool:
    """Ist die geöffnete Datei noch die, die dort liegt? Der Vorgänger löscht sie am Ende."""
    try:
        here, there = os.fstat(fd), os.stat(path)
    except OSError:
        return False
    return (here.st_dev, here.st_ino) == (there.st_dev, there.st_ino)


def _acquire(path: Path) -> int | None:
    while True:
        if (fd := _open(path, create=True)) is None:
            return None
        try:
            held = _lock(fd)
        except BaseException:
            os.close(fd)
            raise
        if held and (fcntl is None or _current(fd, path)):  # Windows löscht keine geöffnete Datei
            return fd
        os.close(fd)
        if not held:
            if os.access(path, os.W_OK):  # sonst liegt sie jemand anderem – vielleicht sperrt er sie
                _remove(path)
            return None


def _remove(path: Path) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass  # inzwischen hat sie der Nächste geöffnet (Windows), oder sie gehört jemand anderem


@contextmanager
def exclusive(container: str | os.PathLike[str]) -> Iterator[None]:
    """Für die Dauer des Blocks ändert kein anderer tres0r-Vorgang diesen Container; ist gerade
    einer dabei: ``Tres0rError``. Nicht verschachteln – auch derselbe Prozess sperrte sich aus."""
    path = lock_path(container)
    try:
        fd = _acquire(path)
    except BlockingIOError:
        raise Tres0rError(f"{container} {BUSY}") from None
    try:
        yield
    finally:
        if fd is not None:
            if fcntl is not None:
                _remove(path)  # noch gesperrt: Wer sie schon offen hat, merkt es an _current
                os.close(fd)
            else:
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                os.close(fd)
                _remove(path)


def exclusively(operation: Callable) -> Callable:
    """Dekorator für Funktionen, deren erster Parameter der Container ist, den sie ändern."""
    @wraps(operation)
    def locked(container, *args, **kwargs):
        with exclusive(container):
            return operation(container, *args, **kwargs)
    return locked


def busy(container: str | os.PathLike[str]) -> bool:
    """Ändert ihn gerade jemand? Dann ist ein Journal daneben kein Zeichen eines Absturzes."""
    if (fd := _open(lock_path(container), create=False)) is None:
        return False
    try:
        _lock(fd)
    except BlockingIOError:
        return True
    finally:
        os.close(fd)
    return False


__all__ = ["BUSY", "busy", "exclusive", "exclusively", "lock_path"]
