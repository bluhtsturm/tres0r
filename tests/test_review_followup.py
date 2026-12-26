"""Fälle, die beim Beheben der Funde T01–T25 dazukamen: gleiche Ursache, andere Stelle –
und die Grenzen der Korrekturen (was weiter gehen muss)."""
import errno
import io
import itertools
import json
import os

import pytest

from conftest import FAST, PASSWORD
from tres0r import cli, container as c, frontend, keys, volumes
from tres0r.errors import Cancelled, FormatError, NameConflict, Tres0rError
from tres0r.exclude import ExcludeRules
from tres0r.progress import CancelToken, Monitor

MIB = 1 << 20


@pytest.fixture
def pwfile(tmp_path_factory):
    file = tmp_path_factory.mktemp("pw") / "pw"
    file.write_text(PASSWORD, encoding="utf-8")
    return str(file)


def link(target, path):
    try:
        os.symlink(target, path)
    except OSError:
        pytest.skip("Symlinks sind hier nicht erlaubt")


def make_set(tmp_path, name="satz", parts=2):
    """Teilesatz mit ``parts`` Teilen; der letzte ist kleiner."""
    src = tmp_path / "daten"
    src.write_bytes(os.urandom(parts * MIB - 300_000))
    out = tmp_path / name
    c.create([src], out, PASSWORD, FAST, split=MIB)
    assert len(volumes.parts_of(out)) == parts
    return src, out


def state(folder):
    return {p.name: p.read_bytes() if p.is_file() else None for p in folder.iterdir()}


# --- T01: Quelle = Ausgabe ---------------------------------------------------------------

def test_source_link_to_the_output_is_refused(tmp_path):
    original = tmp_path / "notiz"
    original.write_text("wichtig")
    link("notiz", tmp_path / "link")
    with pytest.raises(Tres0rError, match="Quelle und Ausgabe"):
        c.create([tmp_path / "link"], original, PASSWORD, FAST, overwrite=True)
    with pytest.raises(Tres0rError, match="Quelle und Ausgabe"):  # auch mit fertigem Plan
        c.create(c.scan([original]), original, PASSWORD, FAST, overwrite=True)
    assert original.read_text() == "wichtig"


def test_link_to_the_output_inside_a_source_folder_is_kept(tmp_path):
    folder = tmp_path / "Backup"
    folder.mkdir()
    (folder / "a").write_text("a")
    out = folder / "b.tres0r"
    c.create([folder], out, PASSWORD, FAST)
    link("b.tres0r", folder / "neueste.tres0r")
    c.create([folder], out, PASSWORD, FAST, overwrite=True)
    assert {e.name for e in c.list_contents(out, PASSWORD)} == {"Backup", "Backup/a", "Backup/neueste.tres0r"}


def test_append_leaves_out_the_container_itself(tmp_path, pwfile, capsys):
    (tmp_path / "a").write_text("a")
    (tmp_path / "b").write_text("b")
    out = tmp_path / "s.tres0r"
    c.create([tmp_path / "a"], out, PASSWORD, FAST)
    before = out.read_bytes()
    with pytest.raises(Tres0rError, match="sich selbst"):
        c.append(out, [out], PASSWORD)
    assert cli.main(["append", str(out), str(out), "--password-file", pwfile]) == 1
    assert out.read_bytes() == before
    c.append(out, [out, tmp_path / "b"], PASSWORD)  # "append s.tres0r *"
    assert cli.main(["append", str(out), str(out), str(tmp_path / "b"), "--password-file", pwfile]) == 0
    assert {e.name for e in c.list_contents(out, PASSWORD)} == {"a", "b"}
    capsys.readouterr()


# --- T02: fremde Dateien neben der Ausgabe --------------------------------------------------

def test_protecting_an_identity_keeps_its_neighbor(tmp_path):
    key = tmp_path / "ich.key"
    keys.write_identity_file(key, keys.generate_identity(), None, None)
    (tmp_path / "ich.key.001").write_text("fremd")
    keys.protect_identity_file(key, "geheim-geheim-1", FAST)
    assert (tmp_path / "ich.key.001").read_text() == "fremd"


def test_decrypting_a_set_onto_its_base_name_keeps_the_set(tmp_path, pwfile, capsys):
    data, out = os.urandom(MIB + 5), tmp_path / "daten"
    with c.atomic_output(out, split=MIB) as f:
        c.encrypt_stream(io.BytesIO(data), f, PASSWORD, FAST)
    parts = state(tmp_path)
    assert cli.main(["decrypt", f"{out}.001", "-o", str(out), "--password-file", pwfile]) == 0
    capsys.readouterr()
    assert out.read_bytes() == data
    assert {k: v for k, v in state(tmp_path).items() if k != "daten"} == parts


def test_single_file_replaces_a_set_but_not_its_neighbors(tmp_path):
    src, out = make_set(tmp_path, parts=3)
    (tmp_path / "satz.2024").write_text("Bericht")
    c.create([src], out, PASSWORD, FAST, overwrite=True)
    assert set(state(tmp_path)) == {"daten", "satz", "satz.2024"}
    assert c.verify(out, PASSWORD).files == 1


def test_force_does_not_overwrite_foreign_files_with_later_numbers(tmp_path):
    src, out = make_set(tmp_path, parts=2)
    (tmp_path / "satz.003").write_text("Bericht")
    before = state(tmp_path)
    src.write_bytes(os.urandom(3 * MIB))
    before["daten"] = src.read_bytes()
    with pytest.raises(Tres0rError, match="satz.003"):
        c.create([src], out, PASSWORD, FAST, split=MIB, overwrite=True)
    assert state(tmp_path) == before


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root darf alles lesen")
def test_replacing_needs_no_permission_to_list_the_folder(tmp_path):
    src, folder = tmp_path / "a", tmp_path / "Ablage"
    src.write_text("a")
    folder.mkdir()
    c.create([src], folder / "s", PASSWORD, FAST)
    folder.chmod(0o300)
    try:
        c.create([src], folder / "s", PASSWORD, FAST, overwrite=True)
    finally:
        folder.chmod(0o700)
    assert c.verify(folder / "s", PASSWORD).files == 1


# --- T03: Austausch eines Satzes ------------------------------------------------------------

@pytest.mark.parametrize("old, new", [(2, 2), (3, 1), (1, 3), (0, 2)])
def test_failed_replacement_restores_everything_at_every_step(tmp_path, monkeypatch, old, new):
    work = tmp_path / "ziel"
    work.mkdir()
    src, out = tmp_path / "daten", work / "satz"
    src.write_bytes(os.urandom(max(1, old) * MIB - 300_000))
    c.create([src], out, PASSWORD, FAST, split=MIB if old else None)  # 0: vorher eine einzelne Datei
    before = state(work)
    src.write_bytes(os.urandom(new * MIB - 300_000))
    real = os.replace
    for step in itertools.count():
        calls = itertools.count()

        def replace(a, b, *args, **kwargs):
            if next(calls) == step:
                raise OSError(errno.EBUSY, "belegt")
            return real(a, b, *args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(os, "replace", replace)
            try:
                c.create([src], out, PASSWORD, FAST, split=MIB, overwrite=True)
                break  # so viele Schritte gibt es nicht
            except OSError:
                pass
        assert state(work) == before, step
    assert step >= new
    assert c.verify(out, PASSWORD).files == 1 and len(state(work)) == new


def test_failed_rollback_names_the_files_and_loses_nothing(tmp_path, monkeypatch):
    src, out = make_set(tmp_path, parts=2)
    old = [p.read_bytes() for p in volumes.parts_of(out)]
    real, broken = os.replace, []

    def replace(a, b, *args, **kwargs):
        if broken or str(b).endswith("satz.002"):
            broken.append(b)
            raise OSError(errno.EIO, "Platte weg")
        return real(a, b, *args, **kwargs)

    monkeypatch.setattr(os, "replace", replace)
    with pytest.raises(Tres0rError, match="nicht verloren") as error:
        c.create([src], out, PASSWORD, FAST, split=MIB, overwrite=True)
    kept = sorted(p for p in tmp_path.iterdir() if p.name.endswith(".alt"))
    assert kept and all(p.name in str(error.value) for p in kept)
    assert {p.read_bytes() for p in tmp_path.iterdir()} >= set(old)


def test_small_sets_of_older_versions_can_still_be_rewritten(tmp_path):
    """Bis 1.3.2 nahm die API Teile unter 1 MiB an; das Passwort muss sich weiter ändern lassen."""
    src, out = tmp_path / "a", tmp_path / "satz"
    src.write_bytes(os.urandom(5000))
    with c._atomic_output(out, overwrite=False, split=2000) as f, open(c.create(
            [src], tmp_path / "einzeln", PASSWORD, FAST).path, "rb") as whole:
        f.write(whole.read())
    count = len(volumes.parts_of(out))
    assert count > 2
    c.change_password(out, PASSWORD, "neues-passwort-1", FAST)
    assert c.verify(out, "neues-passwort-1").files == 1 and len(volumes.parts_of(out)) >= count


# --- T04/T05/T17: Nachbarn mit Ziffern am Ende --------------------------------------------------

@pytest.mark.parametrize("kind", ["Ordner", "Datei"])
def test_numbered_neighbor_does_not_break_a_set(tmp_path, kind):
    _, out = make_set(tmp_path)
    neighbor = tmp_path / "satz.2024"
    neighbor.mkdir() if kind == "Ordner" else neighbor.write_text("Bericht")
    assert c.verify(out, PASSWORD).files == 1
    c.change_password(out, PASSWORD, "neues-passwort-1", FAST)
    assert c.verify(out, "neues-passwort-1").files == 1 and neighbor.exists()


def test_missing_part_is_still_reported(tmp_path):
    _, out = make_set(tmp_path, parts=4)
    volumes.part_name(out, 2).unlink()
    with pytest.raises(FormatError, match="Teil 2 .* fehlt"):
        c.verify(out, PASSWORD)


def test_new_set_does_not_adopt_a_file_that_would_follow(tmp_path):
    src = tmp_path / "daten"
    src.write_bytes(os.urandom(MIB + 5))
    (tmp_path / "satz.003").write_text("Bericht")
    before = state(tmp_path)
    with pytest.raises(Tres0rError, match="satz.003"):
        c.create([src], tmp_path / "satz", PASSWORD, FAST, split=MIB)
    assert state(tmp_path) == before


def test_part_lookalike_does_not_block_a_single_file(tmp_path):
    src = tmp_path / "a"
    src.write_text("a")
    (tmp_path / "bericht.001").write_text("Bericht")
    c.create([src], tmp_path / "bericht", PASSWORD, FAST)
    assert c.verify(tmp_path / "bericht", PASSWORD).files == 1
    assert (tmp_path / "bericht.001").read_text() == "Bericht"


# --- T07/T08: Datenströme --------------------------------------------------------------------------

class Sink:
    def __init__(self, answer):
        self.answer, self.data = answer, b""

    def write(self, data):
        self.data += bytes(data)
        return self.answer

    def flush(self):
        pass


class Blocked(io.RawIOBase):
    def writable(self):
        return True

    def write(self, data):
        return None  # nicht blockierend und voll


def test_stream_targets_without_a_return_value_work_and_stuck_ones_fail():
    sink = Sink(None)
    c.encrypt_stream(io.BytesIO(b"abc"), sink, PASSWORD, FAST)
    plain = Sink(None)
    c.decrypt_stream(io.BytesIO(sink.data), plain, PASSWORD)
    assert plain.data == b"abc"
    for stuck in (Sink(0), Blocked()):
        with pytest.raises(OSError, match="keine Daten"):
            c.encrypt_stream(io.BytesIO(b"abc"), stuck, PASSWORD, FAST)


def test_volume_reader_notices_a_changed_part(tmp_path):
    paths = []
    for number in range(volumes.MAX_OPEN + 4):
        paths.append(tmp_path / f"x.{number + 1:03d}")
        paths[-1].write_bytes(bytes([number]) * 10)
    with volumes.VolumeReader(paths) as reader:
        assert reader.read() == b"".join(p.read_bytes() for p in paths)
        paths[0].write_bytes(b"kurz")
        reader.seek(0)
        with pytest.raises(FormatError, match="verändert"):
            reader.read(1)


# --- T09: strict_names ------------------------------------------------------------------------------

def test_strict_append_unicode_forms_and_legitimate_updates(tmp_path):
    src = tmp_path / "P"
    src.mkdir()
    (src / "Gr\u00fc\u00dfe").write_text("1")
    out = c.create([src], tmp_path / "s", PASSWORD, FAST).path
    before = out.read_bytes()
    other = tmp_path / "neu" / "P"
    other.mkdir(parents=True)
    (other / "Gru\u0308\u00dfe").write_text("2")  # zerlegt, auf dem Schirm gleich
    with pytest.raises(NameConflict):
        c.append(out, [other], PASSWORD, strict_names=True)
    assert out.read_bytes() == before
    (src / "Gr\u00fc\u00dfe").write_text("3")
    (src / "weitere").write_text("4")
    assert c.append(out, [src], PASSWORD, strict_names=True).segment == 1  # derselbe Name: Aktualisierung


def test_strict_append_ignores_names_that_are_gone(tmp_path):
    first, second, third = (tmp_path / n for n in "123")
    for folder in (first, second, third):
        folder.mkdir()
    (first / "x").mkdir()
    (first / "x" / "Datei").write_text("1")
    (second / "x").write_text("jetzt eine Datei")  # x/Datei ist damit nicht mehr sichtbar
    (third / "x").mkdir()
    (third / "x" / "datei").write_text("3")
    out = c.create([first / "x"], tmp_path / "s", PASSWORD, FAST).path
    c.append(out, [second / "x"], PASSWORD, strict_names=True)
    c.append(out, [third / "x"], PASSWORD, strict_names=True)


# --- T10/T11: Zusammenführen --------------------------------------------------------------------------

def test_removed_folder_attributes_stay_removed(tmp_path):
    src = tmp_path / "Fotos"
    src.mkdir()
    try:
        os.setxattr(src, "user.alt", b"1")
    except (AttributeError, OSError):
        pytest.skip("keine erweiterten Attribute")
    out = c.create([src], tmp_path / "s", PASSWORD, FAST, xattrs=True).path
    os.removexattr(src, "user.alt")
    os.setxattr(src, "user.neu", b"2")
    c.append(out, [src], PASSWORD, xattrs=True)
    c.extract(out, tmp_path / "z", PASSWORD, xattrs=True)
    assert [n for n in os.listxattr(tmp_path / "z" / "Fotos") if n.startswith("user.")] == ["user.neu"]


def test_link_source_is_kept_when_it_was_chosen_or_is_current(tmp_path):
    src = tmp_path / "P"
    src.mkdir()
    (src / "a").write_text("alt")
    try:
        os.link(src / "a", src / "b")
    except OSError:
        pytest.skip("keine Hardlinks")
    out = c.create([src], tmp_path / "s", PASSWORD, FAST).path
    c.extract(out, tmp_path / "eins", PASSWORD, only=["P/b"])
    assert (tmp_path / "eins" / "P" / "b").read_text() == "alt"
    (src / "neu").mkdir()
    (src / "neu" / "x").write_text("x")
    c.append(out, [src / "neu"], PASSWORD)
    result = c.extract(out, tmp_path / "zwei", PASSWORD, only=["P/b"])  # a hat keine neuere Fassung
    assert (tmp_path / "zwei" / "P" / "b").read_text() == "alt" and result.entries == 2


# --- T14: Ausschlussmuster ------------------------------------------------------------------------------

@pytest.mark.parametrize("pattern, path, expected", [
    ("/*.log", "a.log", True), ("/*.log", "P/a.log", False),
    ("P/*.log", "P/a.log", True), ("P/*.log", "P/x/a.log", False),
    ("P/**/*.log", "P/a.log", True), ("P/**/*.log", "P/x/y/a.log", True), ("P/**/*.log", "Q/a.log", False),
    ("**/bau", "bau", True), ("**/bau", "P/x/bau", True), ("**/bau", "P/bau/x", False),
    ("P/**", "P", False), ("P/**", "P/x", True), ("P/**", "P/x/y", True),
    ("P/*/z", "P/y/z", True), ("P/*/z", "P/y/y/z", False),
])
def test_exclude_patterns_match_folder_by_folder(pattern, path, expected):
    assert ExcludeRules([pattern]).matches(path, False) is expected


# --- T15: Abbruch ------------------------------------------------------------------------------------------

def test_salvage_can_be_cancelled_inside_the_last_file(tmp_path, monkeypatch):
    src = tmp_path / "gross"
    src.write_bytes(os.urandom(3 * MIB))
    out = c.create([src], tmp_path / "s", PASSWORD, FAST).path
    token = CancelToken()
    real = c._Interruptible.read
    reads = []

    def read(self, n=-1):
        reads.append(n)
        if len(reads) == 5:
            token.cancel()
        return real(self, n)

    monkeypatch.setattr(c._Interruptible, "read", read)
    with pytest.raises(Cancelled):
        c.salvage(out, tmp_path / "z", PASSWORD, progress=Monitor(cancel=token))
    assert len(reads) == 5 and not list((tmp_path / "z").iterdir())


# --- T19/T20/T22: Oberflächen ----------------------------------------------------------------------------

@pytest.mark.parametrize("argv, command", [
    (["pack", "--json"], "pack"), (["unbekannt", "--json"], "unbekannt"), (["--json"], ""),
    (["list", "x", "--js", "--quatsch"], "list"),
])
def test_usage_errors_are_one_json_object(capsys, argv, command):
    try:
        code = cli.main(argv)
    except SystemExit as stop:
        code = stop.code
    out = capsys.readouterr().out
    if argv == ["--json"] and code == 0:
        return  # nur "tres0r": Übersicht
    result = json.loads(out)
    assert code == 1 and (result["ok"], result["command"], result["exit_code"]) == (False, command, 1)
    assert result["error"]["message"]


def test_usage_errors_without_json_stay_text(capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["list", "--", "--json", "zuviel"])
    out, err = capsys.readouterr()
    assert stop.value.code == 1 and not out and "Fehler" in err


@pytest.mark.parametrize("size", ["0", "10K", "quatsch"])
def test_pack_checks_part_size_and_leftovers_before_the_password(tmp_path, capsys, monkeypatch, size):
    monkeypatch.setattr(cli.getpass, "getpass", lambda *a, **k: pytest.fail("zu früh gefragt"))
    (tmp_path / "a").write_text("a")
    assert cli.main(["pack", str(tmp_path / "a"), "-o", str(tmp_path / "s"), "--split", size]) == 1
    assert cli.main(["encrypt", str(tmp_path / "a"), "-o", str(tmp_path / "s"), "--split", size]) == 1
    (tmp_path / "s.007").write_text("Rest")
    assert cli.main(["pack", str(tmp_path / "a"), "-o", str(tmp_path / "s"), "--split", "1M"]) == 1
    assert "s.007" in capsys.readouterr().err


def test_skipped_note_is_short_and_harmless():
    def result(skipped):
        return c.AppendResult("c", 1, 0, 0, 0, skipped=skipped)
    assert frontend.pack_notes(result([])) == ""
    note = frontend.pack_notes(result([f"P/{i}\x1b[31m\n" for i in range(9)]))
    assert "9 ausgelassen" in note and "und 4 weitere" in note
    assert "\x1b" not in note and len(note.strip("\n").splitlines()) == 7


def test_gui_append_explains_skipped_input(tmp_path, monkeypatch):
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO benötigt POSIX")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from tres0r import gui
    app = widgets.QApplication.instance() or widgets.QApplication([])
    source = tmp_path / "Projekt"
    source.mkdir()
    os.mkfifo(source / "Statuskanal")
    out = c.create([source], tmp_path / "s.tres0r", PASSWORD, FAST).path
    result = c.append(out, [source], PASSWORD)
    window, seen = gui.MainWindow(tmp_path), []
    monkeypatch.setattr(window, "choose_sources", lambda *a, **k: [source])
    monkeypatch.setattr(window, "_credentials", lambda *a, **k: PASSWORD)
    monkeypatch.setattr(window, "run_task", lambda title, job, success=None, summary=None: (
        seen.append(summary(result)) if summary else None, result)[1])
    try:
        window.select(out)
        window.append()
        assert any("Statuskanal" in text for text in seen)
    finally:
        window.close()
        app.processEvents()
