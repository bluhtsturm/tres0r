"""Austausch eines Teilesatzes: Stromausfall an jeder Stelle, Fertigstellen mit 'repair' oder dem
nächsten --force – und fremde Dateien, die dabei niemand anfasst."""
import itertools
import json
import os
from pathlib import Path

import pytest

from conftest import FAST, PASSWORD
from tres0r import cli, container as c, volumes
from tres0r.errors import FormatError, Tres0rError

MIB = 1 << 20
OLD, NEW = b"alt" * 50, b"neu" * 50


class PowerLoss(BaseException):
    pass


@pytest.fixture
def power(monkeypatch):
    """power(n): Ab dem n-ten Umbenennen/Löschen ändert sich auf der Platte nichts mehr. Auch das
    Aufräumen im Fehlerfall kommt dann nicht mehr zum Zug – wie nach einem Stromausfall."""
    real_replace, real_unlink = os.replace, Path.unlink

    class Power:
        def __call__(self, step):
            self.left = step
            return self

        def __enter__(self):
            def guarded(real):
                def action(*args, **kwargs):
                    if self.left <= 0:
                        raise PowerLoss
                    self.left -= 1
                    return real(*args, **kwargs)
                return action
            monkeypatch.setattr(os, "replace", guarded(real_replace))
            monkeypatch.setattr(Path, "unlink", guarded(real_unlink))

        def __exit__(self, kind, *_):
            monkeypatch.setattr(os, "replace", real_replace)
            monkeypatch.setattr(Path, "unlink", real_unlink)
            self.lost = kind is PowerLoss
            return self.lost
    return Power()


@pytest.fixture
def work(tmp_path):
    folder = tmp_path / "ziel"
    folder.mkdir()
    return folder


def source(tmp_path, marker, parts):
    """Ordner "Daten", dessen Container ``parts`` Teile hat; "marker" sagt, welche Fassung gilt."""
    folder = tmp_path / f"{marker[:3].decode()}{parts}" / "Daten"
    if not folder.exists():
        folder.mkdir(parents=True)
        (folder / "marker").write_bytes(marker)
        (folder / "x").write_bytes(os.urandom(max(parts, 1) * MIB - 400_000))
    return folder


def pack(tmp_path, work, marker, parts, **options):
    out = work / "satz"
    c.create([source(tmp_path, marker, parts)], out, PASSWORD, FAST, split=MIB if parts else None, **options)
    assert not parts or len(volumes.parts_of(out)) == parts
    return out


def content(tmp_path, out, password=PASSWORD):
    dest = tmp_path / f"aus{len(list(tmp_path.iterdir()))}"
    c.extract(out, dest, password)
    return (dest / "Daten" / "marker").read_bytes()


def names(folder):
    return sorted(p.name for p in folder.iterdir())


def clear(folder):
    for path in folder.iterdir():
        path.unlink()


CASES = [(2, 2), (3, 1), (1, 3), (0, 2), (None, 3)]  # Teile vorher/nachher; 0: einzelne Datei, None: nichts


def crashes(tmp_path, work, power, old, new):
    """Jeden Abbruchpunkt einmal liefern; danach liegt der alte Container samt Resten da."""
    for step in itertools.count():
        clear(work)
        if old is not None:
            pack(tmp_path, work, OLD, old)
        with power(step):
            pack(tmp_path, work, NEW, new, overwrite=True)
        if not power.lost:
            assert step > new
            return
        yield step


@pytest.mark.parametrize("old, new", CASES)
def test_repair_finishes_a_replacement_after_power_loss(tmp_path, work, power, old, new):
    seen = set()
    for step in crashes(tmp_path, work, power, old, new):
        out = work / "satz"
        blocked = volumes.interrupted(out)
        seen.add(blocked)
        if blocked:
            for path in (out, volumes.part_name(out, 1), volumes.part_name(out, 2)):
                with pytest.raises(FormatError, match="tres0r repair"):
                    c.inspect(path)
            assert "neue Container" in c.repair(volumes.part_name(out, 1), None).action, step
        assert content(tmp_path, out) == NEW, step  # sonst fehlte nur das Aufräumen
        volumes.finish_swap(out)
        assert names(work) == [f"satz.{n:03d}" for n in range(1, new + 1)], step
    assert seen == {True, False} or old is None


@pytest.mark.parametrize("old, new", CASES)
def test_next_forced_backup_works_after_power_loss(tmp_path, work, power, old, new):
    for step in crashes(tmp_path, work, power, old, new):
        if volumes.interrupted(work / "satz"):
            with pytest.raises(Tres0rError):  # ohne --force: nichts überschreiben, was noch zu retten ist
                pack(tmp_path, work, NEW, new)
        pack(tmp_path, work, OLD, 2, overwrite=True)
        assert content(tmp_path, work / "satz") == OLD, step
        assert names(work) == ["satz.001", "satz.002"], step


def test_power_loss_during_repair(tmp_path, work, power):
    out = work / "satz"
    for first, second in itertools.product(range(1, 7), range(6)):
        clear(work)
        pack(tmp_path, work, OLD, 3)
        with power(first):
            pack(tmp_path, work, NEW, 2, overwrite=True)
        with power(second):
            volumes.finish_swap(out)
        volumes.finish_swap(out)
        assert content(tmp_path, out) == NEW and names(work) == ["satz.001", "satz.002"], (first, second)


@pytest.mark.parametrize("old, new", [(3, 2), (2, 3), (0, 2)])
def test_old_container_returns_when_the_new_one_is_gone(tmp_path, work, power, old, new):
    """Jemand hat die großen versteckten ".partial"-Dateien weggeräumt: Dann gilt wieder der alte."""
    returned = 0
    for step in crashes(tmp_path, work, power, old, new):
        partial = [p for p in work.iterdir() if p.name.endswith(".partial")]
        if not partial:
            continue
        for path in partial:
            path.unlink()
        if volumes.interrupted(work / "satz"):
            returned += 1
            assert "alte Container" in c.repair(work / "satz", None).action
        else:  # noch nichts umbenannt: Das Journal ist gegenstandslos und stört nicht
            volumes.forget_swap(work / "satz")
        assert content(tmp_path, work / "satz") == OLD, step
        assert names(work) == ([f"satz.{n:03d}" for n in range(1, old + 1)] or ["satz"]), step
    assert returned


def test_changing_the_password_survives_power_loss(tmp_path, work, power):
    out = pack(tmp_path, work, OLD, 3)
    for step in itertools.count():
        with power(step):
            c.change_password(out, PASSWORD, "neues-passwort-1", FAST)
        if not power.lost:
            break
        if volumes.interrupted(out):
            c.repair(out, None)
        assert content(tmp_path, out, "neues-passwort-1") == OLD, step
        volumes.finish_swap(out)
        c.change_password(out, "neues-passwort-1", PASSWORD, FAST)
        assert names(work) == ["satz.001", "satz.002", "satz.003"], step
    assert step > 6


# --- Wann das Journal nicht gilt ---------------------------------------------------------------

def interrupted_set(tmp_path, work, power, step=3):
    out = pack(tmp_path, work, OLD, 2)
    with power(step):
        pack(tmp_path, work, NEW, 2, overwrite=True)
    assert power.lost and volumes.interrupted(out)
    return out


def test_stale_journal_never_replaces_something_newer(tmp_path, work, power):
    """Wer nach dem Absturz von Hand einen anderen Container hinlegt, behält ihn."""
    out = interrupted_set(tmp_path, work, power)
    other = tmp_path / "anderer"
    c.create([source(tmp_path, b"dritter", 2)], other, PASSWORD, FAST, split=MIB)
    for part in volumes.parts_of(other):
        os.replace(part, work / part.name.replace("anderer", "satz"))
    assert not volumes.interrupted(out) and volumes.finish_swap(out) is None
    with pytest.raises(Tres0rError, match="nichts zu reparieren"):
        c.repair(out, PASSWORD)
    assert content(tmp_path, out) == b"dritter"


@pytest.mark.parametrize("damage", ["leer", "halb", "Pfad", "Typ"])
def test_damaged_or_crafted_journal_is_ignored(tmp_path, work, power, damage):
    out = pack(tmp_path, work, OLD, 2)
    victim = work / "fremd"
    victim.write_text("fremd")
    row = [1, "../fremd", None] if damage == "Pfad" else ["1", "abcdefgh", None]
    text = json.dumps({"new": [row], "old": [row]})
    volumes._Swap.journal(out).write_text({"leer": "", "halb": text[:-5]}.get(damage, text))
    assert not volumes.interrupted(out) and volumes.finish_swap(out) is None
    assert content(tmp_path, out) == OLD and victim.read_text() == "fremd"


def test_failure_to_write_the_journal_changes_nothing(tmp_path, work, monkeypatch):
    out = pack(tmp_path, work, OLD, 2)
    before = {p.name: p.read_bytes() for p in work.iterdir()}

    def full(self):
        self.journal(self.base).write_bytes(b"{")
        raise OSError(28, "voll")

    monkeypatch.setattr(volumes._Swap, "save", full)
    with pytest.raises(OSError, match="voll"):
        pack(tmp_path, work, NEW, 2, overwrite=True)
    assert {p.name: p.read_bytes() for p in work.iterdir()} == before
    assert content(tmp_path, out) == OLD


def test_leftovers_inside_the_source_are_not_packed(tmp_path, power):
    folder = tmp_path / "Daten"
    folder.mkdir()
    (folder / "x").write_bytes(os.urandom(2 * MIB))
    out = folder / "satz"
    c.create([folder], out, PASSWORD, FAST, split=MIB)
    expected = {e.name for e in c.list_contents(out, PASSWORD)}
    for step in range(1, 8):
        with power(step):
            c.create([folder], out, PASSWORD, FAST, split=MIB, overwrite=True)
        c.create([folder], out, PASSWORD, FAST, split=MIB, overwrite=True)
        assert {e.name for e in c.list_contents(out, PASSWORD)} == expected == {"Daten", "Daten/x"}, step


def test_cli_repair_needs_no_password_and_reports_json(tmp_path, work, power, capsys, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda *a, **k: pytest.fail("Passwort verlangt"))
    out = interrupted_set(tmp_path, work, power)
    assert cli.main(["info", str(out)]) != 0
    assert "tres0r repair" in capsys.readouterr().err
    assert cli.main(["repair", str(out), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] and "neue Container" in result["action"] and result["size"] == volumes.size_of(out)
    assert content(tmp_path, out) == NEW


# --- --force fasst nur Eigenes an ------------------------------------------------------------------

@pytest.mark.parametrize("name", ["satz", "satz.tres0r"])
def test_force_keeps_numbered_files_that_are_not_proven_parts(tmp_path, name):
    out = tmp_path / name
    c.create([source(tmp_path, OLD, 3)], out, PASSWORD, FAST, split=MIB)
    notes = tmp_path / f"{name}.2024"
    notes.write_text("Notizen")
    c.create([source(tmp_path, NEW, 2)], out, PASSWORD, FAST, split=MIB, overwrite=True)
    assert notes.read_text() == "Notizen" and content(tmp_path, out) == NEW
    assert [p.name for p in volumes.parts_of(out)] == [f"{name}.001", f"{name}.002"]  # .003 war nachweislich alt


@pytest.mark.parametrize("name", ["satz", "satz.tres0r"])
@pytest.mark.parametrize("number, before", [(2, 1), (3, 0), (4, 0)])
def test_foreign_file_in_the_way_is_reported_before_packing(tmp_path, monkeypatch, name, number, before):
    """Auch ohne alten Satz: Wie viele Teile entstehen, sieht man dem Aufruf nicht an."""
    out = tmp_path / name
    if before:
        c.create([source(tmp_path, OLD, 1)], out, PASSWORD, FAST, split=MIB)
    foreign = volumes.part_name(out, number)
    foreign.write_text("fremd")
    folder = source(tmp_path, NEW, 3)
    files = names(tmp_path)
    monkeypatch.setattr(c, "_make_slots", lambda *a, **k: pytest.fail("schon beim Packen"))
    with pytest.raises(Tres0rError, match=rf"{number:03d} gehört nicht nachweislich"):
        c.create([folder], out, PASSWORD, FAST, split=MIB, overwrite=True)
    assert foreign.read_text() == "fremd" and names(tmp_path) == files


@pytest.mark.parametrize("like_windows", [False, True])
def test_size_known_in_advance_counts_hardlinks_never_twice(tmp_path, like_windows):
    """Fund der Windows-CI: scandir meldet dort st_nlink 0 – die Schranke war immer 0, und eine
    fremde Datei im Weg fiel erst nach dem Packen auf."""
    folder = tmp_path / "Daten"
    folder.mkdir()
    (folder / "a").write_bytes(b"x" * 1000)
    (folder / "b").write_bytes(b"x" * 500)
    try:
        os.link(folder / "b", folder / "c")
    except OSError:
        pytest.skip("keine Hardlinks")
    entries = c.scan([folder]).entries
    if like_windows:  # st_nlink ist das vierte Feld
        entries = [(path, arc, os.stat_result((*st[:3], 0, *st[4:]))) for path, arc, st in entries]
    assert c._certain_size(entries) == 1000
