"""Aufgeteilte Container (--split): backup.tres0r.001, .002, …

Die Aufteilung ist reine Byte-Ebene: Die Teile aneinandergehängt ergeben exakt
den normalen Container (``cat backup.tres0r.* | tres0r unpack -`` funktioniert).
Beim Lesen sieht ein ``VolumeReader`` wie eine einzige seekbare Datei aus;
beim Schreiben entstehen zuerst Temporärteile, die erst nach vollständigem
Erfolg umbenannt werden. Fehlende oder abgeschnittene Teile fallen spätestens
beim Abschluss-Chunk auf (Integritätsfehler), eine Lücke in der Nummerierung
schon beim Öffnen.

Welche Datei gehört zu einem Satz? Die Endung allein sagt es nicht – "Bericht.2024"
neben "Bericht" ist eine Datei wie jede andere. Gelesen, eingepackt, verglichen und
gelöscht wird nach denselben Belegen:

* Teil 1 beginnt mit der Container-Kennung, spätere Teile nie (Zufall: 2^-32). Eine
  spätere Nummer mit Kennung ist ein eigenständiger Container, ein Ordner nie ein Teil.
* Alle Teile sind gleich groß, nur der letzte darf kleiner sein.
"""
from __future__ import annotations

import io
import os
import re
import tempfile
from bisect import bisect_right
from collections import OrderedDict
from itertools import accumulate
from pathlib import Path
from typing import Callable, Sequence

from .errors import FormatError, Tres0rError
from .header import MAGIC

MIN_PART = 1 << 20  # 1 MiB – der Header muss ganz in Teil 1 passen
MAX_OPEN = 16  # gleichzeitig offene Teile beim Lesen (macOS erlaubt 256 Dateien je Prozess)
_SUFFIX = re.compile(r"\.(\d{3,})$")
_UNITS = {"": 1, "b": 1, "k": 1 << 10, "kib": 1 << 10, "m": 1 << 20, "mib": 1 << 20,
          "g": 1 << 30, "gib": 1 << 30, "t": 1 << 40, "tib": 1 << 40,
          "kb": 10**3, "mb": 10**6, "gb": 10**9, "tb": 10**12}


def parse_size(text: str) -> int:
    """'4G', '700M', '2GiB', '650MB', '1048576' -> Byte (K/M/G = 1024er, KB/MB/GB = 1000er)."""
    match = re.fullmatch(r"\s*(\d+(?:[.,]\d+)?)\s*([a-zA-Z]*)\s*", text)
    if not match or match.group(2).lower() not in _UNITS:
        raise Tres0rError(f"Unverständliche Größe '{text}' (z. B. 4G, 700M, 650MB).")
    return check_part_size(int(float(match.group(1).replace(",", ".")) * _UNITS[match.group(2).lower()]))


def check_part_size(size: int | None) -> int | None:
    """Teilgröße prüfen, bevor etwas geschrieben wird; None = nicht aufteilen."""
    if size is not None and size < MIN_PART:  # auch 0: hieße sonst still "nicht aufteilen"
        raise Tres0rError("Teile müssen mindestens 1 MiB groß sein.")
    return size


def part_name(base: Path, number: int) -> Path:
    return base.with_name(f"{base.name}.{number:03d}")


def _is_container_start(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def base_of(path: Path) -> Path | None:
    """Basis eines Teilesatzes, falls ``path`` einer ist (x.tres0r.001 oder x.tres0r mit .001).

    Container dürfen auch auf Ziffern enden, einzeln ("Steuer.2024") wie aufgeteilt
    ("Steuer.2024.001"): Gibt es den Namen selbst nicht, aber Teil 1 dazu, ist er die Basis.
    """
    if not os.path.lexists(path) and os.path.lexists(part_name(path, 1)):
        return path
    match = _SUFFIX.search(path.name)
    if match and not path.is_dir():
        if int(match.group(1)) != 1 and _is_container_start(path):
            return None
        return path.with_name(path.name[: match.start()])
    return None


def _candidates(base: Path) -> dict[int, Path]:
    """Was dem Namen nach ein Teil von ``base`` sein könnte, nach Nummer – auch mit Lücken.
    Ordner und eigenständige Container ("Steuer.tres0r.2024") sind es nie."""
    pattern = re.compile(re.escape(base.name) + r"\.(\d{3,})")
    numbers = sorted(n for p in (base.parent if str(base.parent) else Path(".")).iterdir()
                     if (m := pattern.fullmatch(p.name)) and (n := int(m.group(1))) >= 1
                     and p.name == part_name(base, n).name)  # "x.0001" ist kein Teil
    return {n: part for n in numbers if not os.path.isdir(part := part_name(base, n))
            and (n == 1 or not _is_container_start(part))}


def existing_parts(base: Path) -> list[Path]:
    """Alles, was ein Teil von ``base`` sein könnte, nach Nummer – auch mit Lücken (Reste)."""
    return list(_candidates(base).values())


def _ends_set(first: int, last: int, count: int) -> bool:
    """Ist nach ``count`` Teilen Schluss? Größen des ersten und des letzten: Nur der letzte Teil
    ist kleiner als der erste, und ein einzelner unter 1 MiB ist zugleich der letzte."""
    return last < (first if count > 1 else MIN_PART)


def parts_of(base: Path) -> list[Path]:
    """Alle Teile in Reihenfolge; Lücken sind ein Fehler.

    Hinter einem Teil, der erkennbar der letzte ist, gehört nichts mehr dazu: Eine Textdatei
    "Steuer.2024" neben "Steuer.001 …" machte den Satz sonst unlesbar ("Teil 4 fehlt")."""
    found = existing_parts(base)
    if not found or found[0] != part_name(base, 1):
        raise FormatError(f"Teil 1 ({part_name(base, 1).name}) fehlt.")
    for number, part in enumerate(found, start=1):
        if part != part_name(base, number):
            before = found[:number - 1]
            if _ends_set(os.path.getsize(before[0]), os.path.getsize(before[-1]), len(before)):
                return before
            raise FormatError(f"Teil {number} ({part_name(base, number).name}) fehlt – vorhanden ist aber {part.name}.")
    return found


def own_parts(base: Path) -> list[Path]:
    """Teile, die nachweislich zu einem Satz ``base`` gehören, auch wenn dazwischen welche fehlen.

    Nur sie räumt ``--force`` weg, nur sie lässt ``pack`` aus; im Zweifel ist es eine fremde Datei.
    Teil n gehört dazu, wenn er so groß ist wie Teil 1 oder (kleiner, also der letzte) direkt auf
    einen vollen folgt.
    """
    first = part_name(base, 1)
    if not _is_container_start(first):  # vor dem Auflisten: Das darf man nicht in jedem Ordner
        return []
    own = [first]
    try:
        full = os.path.getsize(first)
        if full < MIN_PART:
            return own
        previous = 1  # Nummer des letzten vollen Teils
        for number, part in _candidates(base).items():
            if number == 1:
                continue
            size = os.path.getsize(part)
            if size == full:
                previous = number
            elif size > full or number != previous + 1:
                continue
            own.append(part)
    except OSError:  # verschwunden oder Symlink ins Leere
        pass
    return own


class VolumeReader(io.RawIOBase):
    """Mehrere Dateien als eine lesbare, seekbare Datei. Höchstens ``MAX_OPEN`` sind zugleich
    offen: Bei 4 TiB in 4-GiB-Teilen reichte die Grenze des Systems (oft 1024, macOS 256) nicht."""

    def __init__(self, paths: list[Path]) -> None:
        self._open: OrderedDict[int, io.BufferedReader] = OrderedDict()  # zuerst: close() braucht es immer
        self._paths = list(paths)
        self._sizes = [os.stat(p).st_size for p in self._paths]
        self._starts = list(accumulate(self._sizes, initial=0))
        self.size = self._starts.pop()
        self._pos = 0
        try:
            for index in range(min(MAX_OPEN, len(self._paths))):
                self._file(index)  # übliche Sätze ganz öffnen: Rechtefehler gleich, nicht mittendrin
        except BaseException:
            self.close()
            raise

    def _file(self, index: int):
        f = self._open.get(index)
        if f is None:
            while len(self._open) >= MAX_OPEN:
                self._open.popitem(last=False)[1].close()
            f = self._open[index] = open(self._paths[index], "rb")
            if os.fstat(f.fileno()).st_size != self._sizes[index]:
                raise FormatError(f"{self._paths[index].name} wurde während des Lesens verändert.")
        self._open.move_to_end(index)
        return f

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos, io.SEEK_END: self.size}[whence]
        self._pos = max(0, base + offset)
        return self._pos

    def readinto(self, buffer) -> int:
        view = memoryview(buffer)
        done = 0
        while done < len(view) and self._pos < self.size:
            index = bisect_right(self._starts, self._pos) - 1
            f = self._file(index)
            f.seek(self._pos - self._starts[index])
            chunk = f.read(min(len(view) - done, self._starts[index] + self._sizes[index] - self._pos))
            if not chunk:
                break
            view[done:done + len(chunk)] = chunk
            done += len(chunk)
            self._pos += len(chunk)
        return done

    def close(self) -> None:
        while self._open:
            self._open.popitem()[1].close()
        super().close()


def open_read(path: str | os.PathLike[str]) -> tuple:
    """Container zum Lesen öffnen – einzelne Datei oder Teilesatz: (Datei, Gesamtgröße)."""
    path = Path(path)
    base = base_of(path)
    if base is None:
        f = open(path, "rb")
        return f, os.fstat(f.fileno()).st_size
    reader = VolumeReader(parts_of(base))
    return io.BufferedReader(reader, buffer_size=1 << 16), reader.size


def size_of(path: str | os.PathLike[str]) -> int:
    """Gesamtgröße eines Containers (einzelne Datei oder Teilesatz)."""
    base = base_of(Path(path))
    return sum(os.path.getsize(p) for p in ([path] if base is None else parts_of(base)))


def occupied_by(path: str | os.PathLike[str]) -> Path | None:
    """Was einem neuen Container ``path`` im Weg steht: die Datei selbst oder Teil 1 eines
    Satzes dieses Namens. Eine gewöhnliche Datei "bericht.001" steht "bericht" nicht im Weg."""
    path = Path(path)
    if os.path.lexists(path):
        return path
    first = part_name(path, 1)
    return first if _is_container_start(first) else None


def exists(path: str | os.PathLike[str]) -> bool:
    return occupied_by(path) is not None


def part_filter(output: Path) -> Callable[[Path], bool]:
    """Erkennt, was zur Ausgabe selbst gehört (Teile eines alten Satzes, liegengebliebene
    Temporärdateien) – damit ein Container nicht sich selbst einpackt, wenn er in einem
    Quellordner liegt. Alles andere gehört in den Container, auch wenn es ähnlich heißt."""
    numbered = re.compile(re.escape(output.name) + r"\.\d{3,}")
    temporary = re.compile(r"\." + re.escape(output.name) + r"(\.\d{3,})?\.[a-z0-9_]{8}\.partial")
    folder = (output.parent if str(output.parent) else Path(".")).resolve()
    own: set[str] | None = None

    def is_own(candidate: Path) -> bool:
        nonlocal own
        name = candidate.name  # zuerst der Name: resolve() für jede Datei der Quelle wäre teuer
        if not (numbered.fullmatch(name) or temporary.fullmatch(name)) or candidate.parent.resolve() != folder:
            return False
        if temporary.fullmatch(name):
            return True
        if own is None:
            own = {part.name for part in own_parts(output)}
        return name in own
    return is_own


def display_name(path: str | os.PathLike[str]) -> str:
    base = base_of(Path(path))
    if base is None:
        return Path(path).name
    return f"{base.name}.001…{len(parts_of(base)):03d}"


def part_size_of(path: str | os.PathLike[str]) -> int | None:
    """Teilgröße eines vorhandenen Satzes (für Umschreiben in gleicher Aufteilung)."""
    base = base_of(Path(path))
    if base is None:
        return None
    parts = parts_of(base)
    return os.path.getsize(parts[0]) if len(parts) > 1 else max(MIN_PART, os.path.getsize(parts[0]))


class VolumeWriter(io.RawIOBase):
    """Schreibt fortlaufend in Temporärteile; commit() benennt alle atomar einzeln um."""

    def __init__(self, base: Path, part_size: int) -> None:
        self.base, self.part_size = base, part_size
        self._parent = base.parent if str(base.parent) else Path(".")
        self._temps: list[Path] = []
        self._current = None
        self._written = 0

    def writable(self) -> bool:
        return True

    def _next(self) -> None:
        if self._current is not None:
            self._current.flush()
            os.fsync(self._current.fileno())
            self._current.close()
        number = len(self._temps) + 1
        fd, name = tempfile.mkstemp(dir=self._parent, prefix=f".{part_name(self.base, number).name}.",
                                    suffix=".partial")
        self._temps.append(Path(name))
        self._current = os.fdopen(fd, "wb")
        self._written = 0

    def write(self, data) -> int:
        view = memoryview(data)
        total = len(view)
        while len(view):
            if self._current is None or self._written >= self.part_size:
                self._next()
            take = min(len(view), self.part_size - self._written)
            self._current.write(view[:take])
            self._written += take
            view = view[take:]
        return total

    def commit(self, overwrite: bool, prepare=None, replaces: Sequence[Path] = ()) -> list[Path]:
        """Temporärteile an ihren Platz bringen – ganz oder gar nicht (``_swap_in``).
        ``prepare``: wird für jeden fertigen Temporärteil vor dem Umbenennen aufgerufen.
        ``replaces``: Teile, die sicher zum alten Container gehören (er wird umgeschrieben)."""
        if self._current is None:
            self._next()  # leerer Inhalt: trotzdem ein Teil
        self._current.flush()
        os.fsync(self._current.fileno())
        self._current.close()
        finals = [part_name(self.base, i) for i in range(1, len(self._temps) + 1)]
        obsolete = self._make_room(finals, overwrite, replaces)
        for temp in self._temps if prepare is not None else ():
            prepare(temp)
        _swap_in(list(zip(self._temps, finals)), obsolete)
        self._temps = []
        return finals

    def _make_room(self, finals: list[Path], overwrite: bool, replaces: Sequence[Path]) -> list[Path]:
        """Darf der neue Satz an seinen Platz? Ändert nichts; gibt zurück, was dabei wegfällt."""
        for final in finals:
            if os.path.isdir(final):
                raise Tres0rError(f"{final} ist ein Ordner – bitte einen anderen Namen für den Container wählen.")
        others = [p for p in existing_parts(self.base) if p not in finals]
        obsolete: list[Path] = []
        if overwrite:
            named = self.base.name.endswith(".tres0r")  # so nummeriert heißt nur, was tres0r angelegt hat
            own = {*own_parts(self.base), *replaces}
            for final in finals[1:]:  # Wie viele Teile es werden, weiß vorher niemand – fremde Dateien schonen
                if _is_container_start(final) or (own and not named and os.path.lexists(final) and final not in own):
                    raise Tres0rError(f"{final} gehört nicht zum bisherigen Container und wird nicht überschrieben – "
                                      "bitte die Datei umbenennen oder einen anderen Namen wählen.")
            obsolete = others if named else [p for p in own if p not in finals]
            if os.path.lexists(self.base):  # vorher eine einzelne Datei gleichen Namens
                obsolete = [*obsolete, self.base]
        elif taken := [p for p in finals if os.path.lexists(p)]:
            raise Tres0rError(f"{taken[0]} existiert bereits.")
        left = [p for p in others if p not in obsolete]
        follows = part_name(self.base, len(finals) + 1) in left
        ended = _ends_set(os.path.getsize(self._temps[0]), os.path.getsize(self._temps[-1]), len(finals))
        if left and (follows or not ended):
            raise Tres0rError(f"{left[0]} existiert bereits und gehörte beim Lesen zum neuen Container – bitte die "
                              "Datei umbenennen, löschen oder einen anderen Namen wählen.")
        return obsolete

    def abort(self) -> None:
        if self._current is not None and not self._current.closed:
            self._current.close()
        for temp in self._temps:
            temp.unlink(missing_ok=True)
        self._temps = []

    @property
    def temp_paths(self) -> list[Path]:
        return list(self._temps)


def _swap_in(new: list[tuple[Path, Path]], obsolete: list[Path]) -> None:
    """Fertige Dateien ``(jetzt, künftig)`` an ihren Platz bringen und ``obsolete`` entfernen.

    Scheitert ein Schritt, ist danach alles wie vorher. Jede Umbenennung für sich ist atomar,
    der ganze Satz nicht: Ließ sich Teil 2 nicht ersetzen, blieb ein Gemisch aus neuem und
    altem Container liegen – beide verloren. Deshalb bleibt der alte Stand unter anderem
    Namen erhalten, bis der neue vollständig ist.
    """
    kept: list[tuple[Path, Path]] = []  # (Ablage, eigentlicher Name)

    def set_aside(path: Path) -> None:
        aside = path.with_name(f".{path.name}.{os.urandom(4).hex()}.alt")
        kept.append((aside, path))
        os.replace(path, aside)

    try:
        for path in obsolete:
            set_aside(path)
        for temp, final in new:
            if os.path.lexists(final):
                set_aside(final)
            os.replace(temp, final)
    except BaseException as e:
        restored = {path for aside, path in kept if os.path.lexists(aside)}
        stuck = []
        for temp, final in new:
            if final not in restored and not os.path.lexists(temp):
                _attempt(final.unlink, stuck, f"{final.name} (neu, unvollständig)")
        for aside, path in kept:
            if path in restored:
                _attempt(lambda a=aside, p=path: os.replace(a, p), stuck, f"{aside.name} -> {path.name}")
        if stuck:
            raise Tres0rError(f"Ersetzen fehlgeschlagen ({e}), und der alte Container ließ sich nicht ganz "
                              f"zurückholen. Er ist nicht verloren – in {new[0][1].parent} bitte von Hand "
                              f"umbenennen bzw. entfernen: {', '.join(stuck)}") from e
        raise
    remove_replaced([aside for aside, _ in kept])


def _attempt(action: Callable[[], object], failed: list[str], what: str) -> None:
    try:
        action()
    except OSError:
        failed.append(what)


def remove_replaced(paths: list[Path]) -> None:
    """Alte Dateien löschen, nachdem der neue Container an seinem Platz ist."""
    failed: list[str] = []
    for path in paths:
        _attempt(lambda p=path: p.unlink(missing_ok=True), failed, str(path))
    if failed:
        raise Tres0rError("Der neue Container ist vollständig, aber Dateien des alten ließen sich nicht löschen: "
                          + ", ".join(failed))
