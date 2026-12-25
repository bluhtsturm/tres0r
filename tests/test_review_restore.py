"""T09–T16. Regressionstests für Sicherung und Wiederherstellung."""
import errno
import os
from types import SimpleNamespace

import pytest

from conftest import FAST, PASSWORD
from test_container_v2 import needs_zstd
from tres0r import container as c
from tres0r.errors import Cancelled, InsufficientSpace, NameConflict, Tres0rError
from tres0r.progress import Monitor

MIB = 1 << 20


def pack(tmp_path, src, **kw):
    return c.create([src], tmp_path / "set", PASSWORD, FAST, **kw).path


def test_t09_strict_names_across_segments(tmp_path):
    a, b = tmp_path / "A", tmp_path / "B"
    a.mkdir()
    b.mkdir()
    (a / "Foto.jpg").write_bytes(b"1")
    (b / "foto.jpg").write_bytes(b"2")
    out = pack(tmp_path, a / "Foto.jpg", strict_names=True)
    before = out.read_bytes()
    with pytest.raises(NameConflict):
        c.append(out, [b / "foto.jpg"], PASSWORD, strict_names=True)
    assert out.read_bytes() == before


def set_tag(path, value):
    if not hasattr(os, "setxattr"):
        pytest.skip("user.* benötigt Linux")
    try:
        os.setxattr(path, "user.review", value)
    except OSError as exc:
        pytest.skip(f"Keine user.*-Attribute auf diesem Dateisystem ({exc})")


def test_t10_merged_folder_gets_new_xattrs(tmp_path):
    src = tmp_path / "Fotos"
    src.mkdir()
    set_tag(src, b"alt")
    out = pack(tmp_path, src, xattrs=True)
    set_tag(src, b"neu")
    c.append(out, [src], PASSWORD, xattrs=True)
    dest = tmp_path / "Ziel"
    result = c.extract(out, dest, PASSWORD, xattrs=True)
    assert not result.warnings
    assert os.getxattr(dest / src.name, "user.review") == b"neu"


@pytest.mark.skipif(os.name != "posix", reason="Hardlinks")
def test_t11_implicit_link_source_cannot_publish_obsolete_version(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_bytes(b"alt")
    os.link(a, b)
    out = tmp_path / "set"
    c.create([a, b], out, PASSWORD, FAST)
    a.unlink()
    a.write_bytes(b"neu")
    c.append(out, [a], PASSWORD)
    full, part = tmp_path / "voll", tmp_path / "auswahl"
    c.extract(out, full, PASSWORD)
    assert (full / "a").read_bytes() == b"neu" and (full / "b").read_bytes() == b"alt"
    c.extract(out, part, PASSWORD, only=["b"])
    assert (part / "b").read_bytes() == b"alt"
    if (part / "a").exists():
        assert (part / "a").read_bytes() == (full / "a").read_bytes()


@pytest.mark.parametrize("operation", ["only", pytest.param("compressed", marks=needs_zstd)])
def test_t12_segment_space_follows_selected_plain_files(tmp_path, monkeypatch, operation):
    big, small = tmp_path / "gross", tmp_path / "klein"
    big.write_bytes(b"x" * (3 * MIB))
    small.write_bytes(b"x")
    compressed = operation == "compressed"
    out = pack(tmp_path, big, compress=compressed)
    c.append(out, [small], PASSWORD)
    dest = tmp_path / "Ziel"
    # Es wird nur die Auskunft über den freien Platz ersetzt. Es ist real genug Platz da.
    monkeypatch.setattr(c.shutil, "disk_usage", lambda *_: SimpleNamespace(free=c.SPACE_MARGIN + MIB))
    if compressed:
        with pytest.raises(InsufficientSpace):
            c.extract(out, dest, PASSWORD)
    else:
        c.extract(out, dest, PASSWORD, only=["klein"])
        assert (dest / "klein").read_bytes() == b"x" and not (dest / "gross").exists()


@pytest.mark.parametrize("operation", ["listxattr", "getxattr"])
def test_t13_io_error_reading_requested_attributes_is_visible(tmp_path, monkeypatch, operation):
    src = tmp_path / "Beleg"
    src.write_bytes(b"Test")
    set_tag(src, b"wichtig")
    original = getattr(os, operation)
    errors = []

    def interrupted(path, *args, **kwargs):
        if path == src and (not args or args[0] == "user.review"):
            errors.append(operation)
            raise OSError(errno.EIO, "simulierter Lesefehler")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(os, operation, interrupted)
    try:
        result = c.create([src], tmp_path / "set", PASSWORD, FAST, xattrs=True)
    except (OSError, Tres0rError):
        assert errors
        return
    assert errors
    assert getattr(result, "warnings", None) or result.skipped, "Fehlende Attribute wurden verschwiegen"


def test_t14_root_glob_leaves_nested_file(tmp_path):
    src = tmp_path / "Daten"
    (src / "Unter").mkdir(parents=True)
    (src / ".tres0rignore").write_text("/*.txt\n", encoding="utf-8")
    (src / "oben.txt").touch()
    (src / "Unter" / "unten.txt").touch()
    out = pack(tmp_path, src)
    names = [e.name for e in c.list_contents(out, PASSWORD)]
    assert "Daten/oben.txt" not in names
    assert "Daten/Unter/unten.txt" in names


def test_t15_cancel_last_indexed_entry_before_writing(tmp_path, monkeypatch):
    src = tmp_path / "Daten"
    src.write_bytes(b"x" * (2 * MIB))
    out = pack(tmp_path, src)
    dest = tmp_path / "Ziel"
    dest.mkdir()
    monitor = Monitor()
    copy = c.tarfile.copyfileobj

    def stop_during_copy(*args, **kwargs):
        monitor.cancel.cancel()
        return copy(*args, **kwargs)

    monkeypatch.setattr(c.tarfile, "copyfileobj", stop_during_copy)
    try:
        c.extract(out, dest, PASSWORD, only=["Daten"], progress=monitor)
    except Cancelled:
        assert monitor.cancel.cancelled and not list(dest.iterdir())
        return
    assert monitor.cancel.cancelled
    pytest.fail(f"Abbruch ignoriert, im Ziel: {os.listdir(dest)}")


@pytest.mark.parametrize("operation", ["create", "diff"])
def test_t16_monitor_reaches_scan(tmp_path, operation):
    folder = tmp_path / "Fotos"
    folder.mkdir()
    (folder / "test").touch()
    out = tmp_path / "set"
    events = []
    monitor = Monitor(events.append, interval=0)
    if operation == "create":
        c.create([folder], out, PASSWORD, FAST, progress=monitor)
    else:
        pack(tmp_path, folder)
        c.diff(out, [folder], PASSWORD, progress=monitor)
    assert "durchsuchen" in {e.phase for e in events}


@pytest.mark.parametrize("operation", ["create", "diff"])
def test_t16_cancel_during_scan_stops_before_next_folder(tmp_path, monkeypatch, operation):
    folder = tmp_path / "Fotos"
    (folder / "Unter").mkdir(parents=True)
    (folder / "Unter" / "Bild").touch()
    out = tmp_path / "set"
    if operation == "diff":
        pack(tmp_path, folder)
    monitor = Monitor()
    scandir = os.scandir
    visited = []

    def spy(path):
        if path in (folder, folder / "Unter"):
            visited.append(path.name)
            monitor.cancel.cancel()
        return scandir(path)

    monkeypatch.setattr(os, "scandir", spy)
    with pytest.raises(Cancelled):
        if operation == "create":
            c.create([folder], out, PASSWORD, FAST, progress=monitor)
        else:
            c.diff(out, [folder], PASSWORD, progress=monitor)
    assert visited == ["Fotos"]
