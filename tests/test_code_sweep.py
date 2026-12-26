"""Funde aus dem Durchgang nach 1.3.4 (ohne Sperre: test_concurrent.py)."""
import importlib
import io
import json
import math
import os
import tarfile
import time

import pytest

from tres0r import container, exclude, frontend, kdf, keys, passgen, payload, portability, segments, volumes
from tres0r.cli import main
from tres0r.errors import FormatError, Tres0rError, UnsafeArchive
from tres0r.mount import ContainerFS

from conftest import FAST, PASSWORD, make_tar, snapshot, write_raw_container_v2

OLD = 978_307_200  # 2001-01-01


def pack(sources, out, **kw):
    return container.create(sources, out, PASSWORD, FAST, **kw)


def symlink(target, link, folder=False):
    try:
        os.symlink(target, link, target_is_directory=folder)
    except (OSError, NotImplementedError):
        if os.environ.get("GITHUB_ACTIONS"):
            raise  # dort gehen sie auch unter Windows – sonst bliebe der einzige echte Test dafür still aus
        pytest.skip("Symlinks nicht erlaubt")


@pytest.fixture
def password_file(tmp_path):
    path = tmp_path / "pw"
    path.write_text(PASSWORD, encoding="utf-8")
    return str(path)


# --- ACLs, die dem Besitzer das Schreiben verbieten -----------------------------------------------------
def acl(owner):
    entries = [(0x01, owner, 0), (0x02, 7, 12345), (0x04, 5, 0), (0x10, 7, 0), (0x20, 0, 0)]
    return b"\x02\0\0\0" + b"".join(tag.to_bytes(2, "little") + perm.to_bytes(2, "little") + uid.to_bytes(4, "little")
                                    for tag, perm, uid in entries)


@pytest.fixture
def acl_tree(tmp_path):
    root = tmp_path / "L"
    (root / "innen").mkdir(parents=True)
    (root / "innen" / "datei").write_text("x")
    if not hasattr(os, "setxattr"):
        pytest.skip("ACLs nur unter Linux")
    folders = [root / "innen", root]
    try:
        for folder in folders:
            os.setxattr(folder, "system.posix_acl_access", acl(5))
    except OSError:
        pytest.skip("Dateisystem ohne ACLs")
    yield root
    for folder in reversed(folders):
        folder.chmod(0o700)


def writable(folder):
    for path, _, _ in os.walk(folder):
        os.chmod(path, 0o700)


@pytest.mark.parametrize("appended", [False, True])
def test_acl_without_write_permission_does_not_block_unpacking(tmp_path, acl_tree, appended):
    """Fund: PermissionError beim Verschieben an den Zielort (nur als gewöhnlicher Benutzer; root
    darf alles) – der Container ließ sich mit --acls nicht entpacken, und Reste blieben liegen."""
    out = pack([acl_tree], tmp_path / "c.tres0r", acls=True).path
    if appended:
        container.append(out, [acl_tree], PASSWORD, acls=True)
    dest = tmp_path / "z"
    result = container.extract(out, dest, PASSWORD, acls=True)
    try:
        assert result.warnings == [] and os.listdir(dest) == ["L"]
        for name in ("L", "L/innen"):
            assert os.getxattr(dest / name, "system.posix_acl_access") == os.getxattr(
                tmp_path / name, "system.posix_acl_access")
        assert (dest / "L" / "innen" / "datei").read_text() == "x"
    finally:
        writable(dest)


def test_failed_unpack_with_acls_leaves_nothing(tmp_path, acl_tree, monkeypatch):
    out = pack([acl_tree], tmp_path / "c.tres0r", acls=True).path

    def full(*args):
        raise OSError(28, "Kein Platz")
    monkeypatch.setattr(container, "_deliver", full)
    with pytest.raises(OSError):
        container.extract(out, tmp_path / "z", PASSWORD, acls=True)
    assert os.listdir(tmp_path / "z") == []


@pytest.mark.skipif(os.name != "posix", reason="nur POSIX")
def test_folder_without_write_permission_is_moved_and_keeps_its_mode(tmp_path, monkeypatch):
    """Dasselbe ohne ACL-Dateisystem und auch als root: os.replace verhält sich wie für einen Benutzer."""
    real = os.replace

    def replace(source, target):
        if os.path.isdir(source) and not os.stat(source).st_mode & 0o200:
            raise PermissionError(13, "Permission denied")
        real(source, target)
    monkeypatch.setattr(os, "replace", replace)
    source, target = tmp_path / "a", tmp_path / "b"
    source.mkdir(mode=0o555)
    container._move(source, target)
    assert target.stat().st_mode & 0o777 == 0o555 and not source.exists()
    monkeypatch.setattr(os, "replace", lambda *a: (_ for _ in ()).throw(PermissionError(13, "ganz verboten")))
    with pytest.raises(PermissionError):
        container._move(target, source)
    assert target.stat().st_mode & 0o777 == 0o555


@pytest.mark.skipif(not hasattr(os, "setxattr"), reason="nur Linux")
def test_newer_segment_decides_about_attributes(tmp_path):
    """Attribute werden erst nach dem Zusammenführen gesetzt – es gilt je Eintrag die neueste Fassung."""
    root = tmp_path / "P"
    (root / "ordner").mkdir(parents=True)
    (root / "wird-datei").mkdir()
    for name in ("bleibt", "verliert", "wird-datei/innen"):
        (root / name).write_text(name)
    try:
        for name in ("bleibt", "verliert", "ordner", "wird-datei/innen"):
            os.setxattr(root / name, "user.stand", b"alt")
    except OSError:
        pytest.skip("Dateisystem ohne user-xattrs")
    out = pack([root], tmp_path / "c.tres0r", xattrs=True).path
    os.removexattr(root / "verliert", "user.stand")
    os.setxattr(root / "ordner", "user.stand", b"neu")
    (root / "wird-datei" / "innen").unlink()
    (root / "wird-datei").rmdir()
    (root / "wird-datei").write_text("jetzt eine Datei")
    container.append(out, [root], PASSWORD, xattrs=True)
    result = container.extract(out, tmp_path / "z", PASSWORD, xattrs=True)
    found = {name: dict((k, os.getxattr(tmp_path / "z" / "P" / name, k)) for k in os.listxattr(tmp_path / "z" / "P" / name)
                        if k.startswith("user."))
             for name in ("bleibt", "verliert", "ordner", "wird-datei")}
    assert found == {"bleibt": {"user.stand": b"alt"}, "verliert": {}, "ordner": {"user.stand": b"neu"}, "wird-datei": {}}
    assert result.warnings == []


# --- Ordnerzeiten ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("damaged", [False, True])
@pytest.mark.parametrize("operation", ["salvage", "extract"])
def test_folder_times_survive(tmp_path, operation, damaged):
    """Fund: 'salvage' holt die Einträge einzeln heraus – alle Ordner bekamen die Zeit "jetzt"."""
    root = tmp_path / "P"
    (root / "a" / "b").mkdir(parents=True)
    for name in ("eins", "a/zwei", "a/b/drei"):
        (root / name).write_bytes(os.urandom(100_000))
    for folder in ("a/b", "a", "."):
        os.utime(root / folder, (OLD, OLD))
    out = pack([root], tmp_path / "c.tres0r").path
    if damaged:
        if operation == "extract":
            pytest.skip("extract lehnt Beschädigtes ab")
        data = bytearray(out.read_bytes())
        data[len(data) // 2] ^= 1
        out.write_bytes(data)
    getattr(container, operation)(out, tmp_path / "z", PASSWORD)
    for folder in ("P", "P/a", "P/a/b"):
        assert (tmp_path / "z" / folder).stat().st_mtime == OLD, folder


# --- Links nach außen -----------------------------------------------------------------------------------
@pytest.mark.parametrize("name,target,outside", [
    ("P/l", "x", False), ("P/l", "../Q/x", False), ("P/l", "..", False), ("P/l", "../..", True),
    ("P/a/l", "../../x", False), ("P/a/l", "../../../x", True), ("P/l", "/etc/passwd", True), ("l", "../x", True),
    ("P/l", "a/../../../x", True), ("P/l", "..x/y", False)])
def test_which_links_lead_outside(name, target, outside):
    assert container._outside_link(name, target) is outside


@pytest.mark.skipif(os.name != "posix", reason="absolute POSIX-Ziele")
def test_outside_links_are_announced_when_packing(tmp_path, password_file, capsys):
    """Fund: Ein Ordner mit einem absoluten Symlink (jede venv) wurde ohne Hinweis gepackt, und
    'unpack' lehnte dann den ganzen Container ab – mit einer englischen Meldung ohne Ausweg."""
    root = tmp_path / "P"
    root.mkdir()
    (root / "datei").write_text("inhalt")
    (root / "py\x1b").symlink_to("/usr/bin/python3")
    (root / "innen").symlink_to("datei")
    out = tmp_path / "c.tres0r"
    assert main(["pack", str(root), "-o", str(out), "--level", "schnell", "--password-file", password_file]) == 0
    err = capsys.readouterr().err
    assert "1 Symlink(s) zeigen aus dem Container hinaus" in err and "P/py\\x1b -> /usr/bin/python3" in err
    assert main(["append", str(out), str(root), "--password-file", password_file, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["outside_links"] == ["P/py\x1b -> /usr/bin/python3"]
    assert main(["unpack", str(out), "-o", str(tmp_path / "z"), "--password-file", password_file]) == 3
    err = capsys.readouterr().err
    assert "Link nach außen" in err and "tres0r salvage" in err and "absolute path" not in err
    result = container.salvage(out, tmp_path / "s", PASSWORD)
    assert (tmp_path / "s" / "P" / "datei").read_text() == "inhalt" and len(result.damaged) == 2
    result = container.create([root], tmp_path / "d.tres0r", PASSWORD, FAST)
    assert result.outside_links == ["P/py\x1b -> /usr/bin/python3"]
    note = frontend.pack_notes(result)
    assert "zeigen aus dem Container hinaus" in note and "\x1b" not in note


def member(name, kind=tarfile.REGTYPE, link=""):
    ti = tarfile.TarInfo(name)
    ti.type, ti.linkname = kind, link
    return ti, b"" if kind == tarfile.REGTYPE else None


@pytest.mark.parametrize("bad,text", [
    (member("l", tarfile.SYMTYPE, "/etc/passwd"), "Link nach außen"), (member("d", tarfile.CHRTYPE), "Gerätedatei")])
def test_refusals_are_german_and_do_not_mention_the_staging_folder(tmp_path, bad, text):
    path = tmp_path / "c.tres0r"
    write_raw_container_v2(path, make_tar([bad]))
    with pytest.raises(UnsafeArchive, match=text) as e:
        container.extract(path, tmp_path / "z", PASSWORD)
    assert ".tres0r-" not in str(e.value)


# --- Hardlinks, Zielkonflikt ------------------------------------------------------------------------------
def test_selecting_hardlinks_is_linear():
    """Fund: Für jeden Hardlink wurde rückwärts gesucht – 8000 Links brauchten 2,5 s, 80000 vier Minuten."""
    first = payload.IndexEntry("P/0", "f", 0, 0, 0, 0)
    index = [first] + [payload.IndexEntry(f"P/{i}", "h", 0, 0, 0, 0, None, "P/0") for i in range(1, 60_000)]
    start = time.perf_counter()
    assert len(container._select(index, ["P/*"])) == len(index)
    assert time.perf_counter() - start < 10
    # Ziel ist der letzte gleichnamige Eintrag DAVOR
    index = [first, first, payload.IndexEntry("P/h", "h", 0, 0, 0, 0, None, "P/0"), first]
    assert container._select(index, ["P/h"]) == [1, 2]
    with pytest.raises(FormatError):
        container._select([payload.IndexEntry("P/h", "h", 0, 0, 0, 0, None, "P/0"), first], ["P/h"])


@pytest.mark.parametrize("appended", [False, True])
def test_conflict_in_target_is_noticed_before_unpacking(tmp_path, monkeypatch, appended):
    root = tmp_path / "P"
    root.mkdir()
    (root / "a").write_text("a")
    out = pack([root], tmp_path / "c.tres0r").path
    if appended:
        container.append(out, [root], PASSWORD)
    (tmp_path / "z" / "P").mkdir(parents=True)

    def unpack(*args, **kw):
        raise AssertionError("schon entpackt")
    with monkeypatch.context() as patched:
        patched.setattr(container, "_NameGuard", unpack)
        with pytest.raises(Tres0rError, match="existiert bereits: P"):
            container.extract(out, tmp_path / "z", PASSWORD)
    assert os.listdir(tmp_path / "z") == ["P"]


# --- Symlinks unter Windows und beim Vergleichen ------------------------------------------------------------
def test_symlinks_work_after_unpacking(tmp_path):
    """Unter Windows (CI): Ziele mit "/" und Links auf Ordner, die erst später entpackt werden, führten
    nirgends hin; im Container stand das Ziel mit "\\"."""
    root = tmp_path / "P"
    (root / "z" / "tief").mkdir(parents=True)
    (root / "z" / "tief" / "datei").write_text("inhalt")
    symlink(os.path.join("z", "tief"), root / "a-ordner", folder=True)
    symlink("a-ordner", root / "a-kette", folder=True)
    symlink(os.path.join("z", "tief", "datei"), root / "a-datei")
    out = pack([root], tmp_path / "c.tres0r").path
    with container._open_segments(out, PASSWORD) as opened:
        links = {e.name: e.link for e in opened[0].read_index() if e.link}
    assert links == {"P/a-ordner": "z/tief", "P/a-kette": "a-ordner", "P/a-datei": "z/tief/datei"}
    container.extract(out, tmp_path / "e", PASSWORD)
    for link in ("a-ordner/datei", "a-kette/datei", "a-datei"):
        assert (tmp_path / "e" / "P" / link).read_text() == "inhalt"
    assert container.diff(out, [tmp_path / "e" / "P"], PASSWORD).identical


@pytest.mark.skipif(os.name != "posix", reason="simuliert Windows unter POSIX")
def test_windows_link_targets_and_kinds(tmp_path, monkeypatch):
    made = []
    real = os.symlink
    monkeypatch.setattr(os, "symlink", lambda src, dst, target_is_directory=False: (
        made.append((os.path.basename(dst), src, target_is_directory)), real(src, dst)))
    guard = container._NameGuard(tmp_path, rename=False, windows=True)
    guard._make_link(member("a", tarfile.SYMTYPE, "ordner")[0], str(tmp_path / "a"))
    guard._make_link(member("b", tarfile.SYMTYPE, "x/y")[0], str(tmp_path / "b"))
    (tmp_path / "ordner").mkdir()
    guard._make_link(member("c", tarfile.SYMTYPE, "ordner")[0], str(tmp_path / "c"))
    guard.finish()
    assert made == [("a", "ordner", False), ("b", "x\\y", False), ("c", "ordner", True), ("a", "ordner", True)]


@pytest.mark.skipif(os.name != "posix", reason="Symlinks")
def test_diff_accepts_simplified_link_targets(tmp_path):
    """Fund: Neuere Pythons entpacken "./x" als "x" – 'diff' meldete danach "Link geändert"."""
    root = tmp_path / "P"
    (root / "o").mkdir(parents=True)
    (root / "x").write_text("x")
    for name, target in (("l1", "./x"), ("l2", "o/../x"), ("l3", "o/"), ("l4", "x")):
        os.symlink(target, root / name)
    out = pack([root], tmp_path / "c.tres0r").path
    container.extract(out, tmp_path / "z", PASSWORD)
    assert container.diff(out, [tmp_path / "z" / "P"], PASSWORD).identical
    (root / "l4").unlink()
    (root / "l4").symlink_to("o")
    assert [c.name for c in container.diff(out, [root], PASSWORD).changes] == ["P/l4"]


# --- mount: Lesefehler ------------------------------------------------------------------------------------
def test_mount_recovers_from_a_temporary_read_error(tmp_path):
    """Fund: Nach einem Lesefehler (Netzlaufwerk kurz weg) stand der Datenstrom irgendwo in der Mitte;
    der nächste Leseversuch konnte falsche Daten liefern – ohne Fehler."""
    (tmp_path / "gross").write_bytes(os.urandom(900_000))
    out = pack([tmp_path / "gross"], tmp_path / "c.tres0r").path
    data = (tmp_path / "gross").read_bytes()
    fs = ContainerFS(out, PASSWORD)
    handle = fs.open("/gross")
    assert handle.read(0, 1000) == data[:1000]
    stream, fail = handle._source, [True]

    class Flaky:
        def read(self, n):
            chunk = stream.read(n)  # der Strom ist schon weiter, dann scheitert es
            if fail.pop() if fail else False:
                raise OSError(5, "Eingabe-/Ausgabefehler")
            return chunk
    handle._source = Flaky()
    with pytest.raises(OSError):
        handle.read(1000, 1000)
    assert handle.read(1000, 1000) == data[1000:2000]
    assert handle.read(500_000, 1000) == data[500_000:501_000]
    fs.close()


# --- Präparierte Werte --------------------------------------------------------------------------------------
@pytest.mark.parametrize("field", ["s", "o", "k"])
def test_huge_numbers_in_the_index_are_refused(tmp_path, field):
    raw = {"n": "a", "t": "f", "s": 0, "m": 0, "o": 0, "k": 0}
    assert payload._entry({**raw, field: (1 << 63) - 1})
    with pytest.raises(FormatError):
        payload._entry({**raw, field: 10 ** 400})


def test_format_size_survives_any_number():
    assert container.format_size(10 ** 400).endswith("TiB") and container.format_size(1536) == "1.5 KiB"


def test_deeply_nested_journals_are_ignored(tmp_path):
    (tmp_path / "a").write_text("a")
    out = pack([tmp_path / "a"], tmp_path / "c.tres0r").path
    nested = "[" * 200_000
    segments.journal_path(out).write_text(nested)
    volumes._Swap.journal(out).write_text(nested)
    assert segments.read_journal(out) is None and volumes._Swap.load(out) is None
    assert container.verify(out, PASSWORD).files == 1


@pytest.mark.parametrize("seconds", [math.nan, math.inf, 0, -1])
def test_calibrate_refuses_impossible_times(seconds):
    with pytest.raises(ValueError, match="Zielzeit"):
        kdf.calibrate(seconds)


def test_printable_shows_what_reverses_the_reading_direction():
    """Fund: "rechnung<U+202E>gpj.exe" erscheint im Terminal als "rechnungexe.jpg"."""
    assert portability.printable("rechnung\u202egpj.exe") == "rechnung\\u202egpj.exe"
    assert portability.printable("a\u2028b\u2066c\x1b") == "a\\u2028b\\u2066c\\x1b"
    untouched = "Übung \u05d0\u05d1 \u0627\u0628 👩\u200d💻 x\u200fy"  # Schriften und Emojis bleiben, wie sie sind
    assert portability.printable(untouched) == untouched


# --- Textdateien in falscher Kodierung -------------------------------------------------------------------------
def test_wrong_encoding_names_the_file(tmp_path, password_file, capsys):
    """Fund: Nur "'utf-8' codec can't decode byte 0xe4 in position 1" – welche Datei, blieb offen."""
    latin = tmp_path / "latin"
    latin.write_bytes("größe\n".encode("latin-1"))
    (tmp_path / "a").write_text("a")
    base = ["pack", str(tmp_path / "a"), "-o", str(tmp_path / "c.tres0r"), "--level", "schnell"]
    for extra in (["--password-file", str(latin)], ["--password-file", password_file, "-R", str(latin)],
                  ["--password-file", password_file, "--exclude-from", str(latin)]):
        assert main([*base, *extra]) == 1
        err = capsys.readouterr().err
        assert f"{latin} ist keine Textdatei in UTF-8" in err and "codec" not in err
    for read in (passgen.load_wordlist_file, exclude.ExcludeRules.from_file, keys.load_verify_keys,
                 lambda path: keys.protect_identity_file(path, "x")):
        with pytest.raises(Tres0rError, match="latin ist keine Textdatei"):
            read(latin)


def test_password_from_stdin_in_wrong_encoding(tmp_path, monkeypatch, capsys):
    (tmp_path / "a").write_text("a")
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"gr\xf6\xdfe\n"), encoding="utf-8"))
    assert main(["pack", str(tmp_path / "a"), "-o", str(tmp_path / "c.tres0r"), "--password-file", "-"]) == 1
    assert "von stdin ist kein gültiges UTF-8" in capsys.readouterr().err


def test_bad_pattern_in_ignore_file_names_the_file(tmp_path):
    root = tmp_path / "P"
    root.mkdir()
    (root / ".tres0rignore").write_text("*.log\n!wichtig.log\n")
    with pytest.raises(Tres0rError, match=r"\.tres0rignore: Negierte Muster"):
        pack([root], tmp_path / "c.tres0r")


# --- Startordner -------------------------------------------------------------------------------------------------
def test_start_folder(tmp_path):
    """Fund: 'tres0r gui ~unbekannt' endete im Traceback, ein Tippfehler zeigte einen leeren Baum."""
    (tmp_path / "datei").write_text("x")
    assert frontend.start_folder(None) is None and frontend.start_folder(tmp_path) == tmp_path
    # Windows rät bei unbekannten Benutzern "C:\\Users\\NAME", statt zu scheitern
    for wrong, text in (("~gibtesnicht-xyz", "Benutzerordner|gibt es nicht"), (tmp_path / "fehlt", "gibt es nicht"),
                        (tmp_path / "datei", "kein Ordner")):
        with pytest.raises(Tres0rError, match=text):
            frontend.start_folder(wrong)


@pytest.mark.parametrize("command", ["tui", "gui"])
def test_front_ends_check_the_start_folder(tmp_path, command, capsys, monkeypatch):
    pytest.importorskip({"tui": "textual", "gui": "PySide6.QtWidgets"}[command])
    module = importlib.import_module(f"tres0r.{command}")

    def opened(*args):
        raise AssertionError("Oberfläche geöffnet")
    monkeypatch.setattr(module, {"tui": "Tres0rApp", "gui": "MainWindow"}[command], opened)
    assert main([command, str(tmp_path / "fehlt")]) == 1
    assert "gibt es nicht" in capsys.readouterr().err


def test_locked_folders_do_not_crash_the_checks(tmp_path, monkeypatch):
    """Path.exists() und is_dir() werfen ohne Suchrecht im Ordner (bis Python 3.13), os.path nicht."""
    from pathlib import Path

    def locked(self, **kw):
        raise PermissionError(13, "Permission denied", str(self))
    for name in ("exists", "is_dir", "is_file"):
        monkeypatch.setattr(Path, name, locked)
    assert container._existing_ancestor(tmp_path / "x" / "y") == tmp_path


def test_unpacked_tree_is_complete(tmp_path):
    """Gegenprobe zu den Umbauten beim Entpacken: Inhalt, Zeiten, Hardlinks, angehängte Fassungen."""
    root = tmp_path / "P"
    (root / "o" / "leer").mkdir(parents=True)
    (root / "a").write_bytes(b"a" * 70_000)
    (root / "o" / "b").write_text("b")
    out = pack([root], tmp_path / "c.tres0r").path
    (root / "o" / "b").write_text("neuer")
    os.utime(root / "o", (OLD, OLD))
    container.append(out, [root], PASSWORD)
    container.extract(out, tmp_path / "z", PASSWORD)
    assert snapshot(tmp_path / "z" / "P") == snapshot(root)
    assert (tmp_path / "z" / "P" / "o").stat().st_mtime == OLD
