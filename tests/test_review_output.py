"""T01–T08. Auch T17, T24 und T25. Ausschließlich künstliche Daten in pytest-Verzeichnissen."""
import io
import json
import os
from pathlib import Path

import pytest

from conftest import FAST, PASSWORD
from tres0r import LEVELS, cli, container as c, volumes
from tres0r.errors import Tres0rError

MIB = 1 << 20


def put(path, data=b"Original"):
    path.write_bytes(data)
    return path


def test_t01_pack_does_not_replace_its_explicit_source(tmp_path):
    src = put(tmp_path / "notiz")
    try:
        c.create([src], src, PASSWORD, FAST, overwrite=True)
    except (Tres0rError, ValueError):
        assert src.read_bytes() == b"Original"
        return
    pytest.fail(f"Quelle ersetzt, noch enthalten: {c.list_contents(src, PASSWORD)}")


def test_t01_cli_does_not_verify_empty_replacement(tmp_path, capsys, monkeypatch):
    for name in LEVELS:
        monkeypatch.setitem(LEVELS, name, FAST)
    src = put(tmp_path / "notiz")
    pw = tmp_path / "pw"
    pw.write_text(PASSWORD, encoding="utf-8")
    code = cli.main(["pack", str(src), "-o", str(src), "--force", "--verify",
                     "--password-file", str(pw), "--offline", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert (code, data.get("entries"), data.get("verified")) != (0, 0, True)
    assert code == 1 and src.read_bytes() == b"Original"


def test_t02_decrypt_force_preserves_neighbor(tmp_path, capsys):
    raw = tmp_path / "daten.tres0r"
    with raw.open("wb") as target:
        c.encrypt_stream(io.BytesIO(b"Neu"), target, PASSWORD, FAST)
    pw = tmp_path / "pw"
    pw.write_text(PASSWORD, encoding="utf-8")
    target = put(tmp_path / "bericht")
    neighbor = put(tmp_path / "bericht.001", b"Andere Datei")
    code = cli.main(["decrypt", str(raw), "-o", str(target), "--force", "--password-file", str(pw)])
    capsys.readouterr()
    assert neighbor.is_file() and neighbor.read_bytes() == b"Andere Datei"
    assert (code == 0 and target.read_bytes() == b"Neu") or (code != 0 and target.read_bytes() == b"Original")


def test_t03_failed_volume_commit_preserves_old_set(tmp_path, monkeypatch):
    src, out = put(tmp_path / "daten", b"a" * (MIB + 50)), tmp_path / "set"
    c.create([src], out, PASSWORD, FAST, split=MIB)
    original = {p: p.read_bytes() for p in volumes.parts_of(out)}
    assert len(original) == 2
    put(src, b"b" * (MIB + 50))
    real_replace = os.replace
    failures = []

    def fail_once(src, dst, *args, **kwargs):
        if not failures and Path(dst) == tmp_path / "set.002":
            failures.append(True)
            raise OSError("Teil 2 belegt")
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "replace", fail_once)
    with pytest.raises((OSError, Tres0rError)):
        c.create([src], out, PASSWORD, FAST, split=MIB, overwrite=True)
    assert failures
    changed = [p.name for p, data in original.items() if not p.exists() or p.read_bytes() != data]
    assert changed == []
    assert c.verify(out, PASSWORD).files == 1


@pytest.mark.parametrize("operation", ["pack", "diff"])
def test_t04_numeric_neighbor_of_single_file_is_user_data(tmp_path, operation):
    folder = tmp_path / "Archiv"
    folder.mkdir()
    out, neighbor = folder / "Bericht", folder / "Bericht.2024"
    if operation == "pack":
        put(neighbor)
    c.create([folder], out, PASSWORD, FAST)
    if operation == "pack":
        assert "Archiv/Bericht.2024" in [e.name for e in c.list_contents(out, PASSWORD)]
    else:
        put(neighbor)
        changes = c.diff(out, [folder], PASSWORD).changes
        assert [(d.name, d.status) for d in changes] == [("Archiv/Bericht.2024", c.DIFF_NEW)]


def test_t05_split_base_with_year_can_be_opened(tmp_path):
    out = tmp_path / "Steuer.2024"
    src = put(tmp_path / "Beleg")
    result = c.create([src], out, PASSWORD, FAST, split=MIB)
    first = tmp_path / "Steuer.2024.001"
    assert result.size == first.stat().st_size
    for path in (out, first):
        assert c.verify(path, PASSWORD).files == 1


@pytest.mark.parametrize("mode", ["extract", "segments", "salvage"])
def test_t06_rollback_on_last_move(tmp_path, monkeypatch, mode):
    a, b = put(tmp_path / "a"), put(tmp_path / "b")
    dest = tmp_path / "Ziel"
    dest.mkdir()
    sentinel = put(dest / "vorhanden")
    out = tmp_path / "set"
    c.create([a, b], out, PASSWORD, FAST)
    if mode == "segments":
        c.append(out, [b], PASSWORD)
    real_replace = os.replace
    failures = []

    def fail_once(src, dst, *args, **kwargs):
        if not failures and Path(dst) == dest / "b":
            failures.append(True)
            raise OSError("Ziel belegt")
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "replace", fail_once)
    action = c.salvage if mode == "salvage" else c.extract
    with pytest.raises((OSError, Tres0rError)):
        action(out, dest, PASSWORD)
    assert failures
    assert sorted(p.name for p in dest.iterdir()) == ["vorhanden"]
    assert sentinel.read_bytes() == b"Original"


class ShortSink(io.BytesIO):
    """Erlaubter kurzer Schreibvorgang mit positiver Bytezahl."""
    def write(self, data):
        return super().write(data[:137])


@pytest.mark.parametrize("side", ["encrypt", "decrypt"])
def test_t07_stream_short_write(side):
    data = b"Beispiel" * 10000
    encoded = ShortSink() if side == "encrypt" else io.BytesIO()
    result = c.encrypt_stream(io.BytesIO(data), encoded, PASSWORD, FAST)
    assert result.bytes == len(data)
    encoded.seek(0)
    decoded = ShortSink() if side == "decrypt" else io.BytesIO()
    result = c.decrypt_stream(encoded, decoded, PASSWORD)
    received = len(decoded.getvalue())
    assert received == result.bytes == len(data)
    assert decoded.getvalue() == data


def test_t08_many_volumes_open_lazily(tmp_path, monkeypatch):
    # Simuliertes Limit nur für Teil-Dateien. Kein Ändern der Prozesslimits.
    import builtins
    paths = [put(tmp_path / f"set.{i:03}", bytes([i])) for i in range(1, 81)]
    handles = []
    real_open = builtins.open

    def limited_open(path, *args, **kwargs):
        if Path(path) in paths and sum(not f.closed for f in handles) >= 32:
            raise OSError(24, "Zu viele Dateien gleichzeitig offen")
        f = real_open(path, *args, **kwargs)
        handles.append(f)
        return f

    monkeypatch.setattr(volumes, "open", limited_open, raising=False)
    try:
        with volumes.VolumeReader(paths) as reader:
            assert reader.read() == bytes(range(1, 81))
            reader.seek(6)
            assert reader.read(2) == bytes([7, 8])
    finally:
        for handle in handles:
            handle.close()


def test_t17_standalone_container_after_last_volume_survives(tmp_path):
    src = put(tmp_path / "Quelle")
    base, other = tmp_path / "Reihe", tmp_path / "Reihe.002"
    c.create([src], base, PASSWORD, FAST, split=MIB)  # genau Reihe.001
    assert c.verify(base, PASSWORD).files == 1
    try:
        c.create([src], other, PASSWORD, FAST)  # eigenständiger Container
    except Tres0rError:
        assert not other.exists() and c.verify(base, PASSWORD).files == 1
        return
    original = other.read_bytes()
    assert c.verify(other, PASSWORD).files == 1
    try:
        c.create([src], base, PASSWORD, FAST, split=MIB, overwrite=True)
    except Tres0rError:
        pass  # eindeutiger Abbruch ist ebenfalls in Ordnung
    assert other.is_file() and other.read_bytes() == original
    assert c.verify(base, PASSWORD).files == 1


def test_t24_directory_not_valid_split_output(tmp_path):
    src = put(tmp_path / "Daten")
    folder = tmp_path / "Ziel"
    folder.mkdir()
    with pytest.raises((OSError, Tres0rError, ValueError)):
        c.create([src], folder, PASSWORD, FAST, split=MIB, overwrite=True)
    assert folder.is_dir()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["Daten", "Ziel"]


@pytest.mark.parametrize("size", [0, -1, 512])
def test_t25_reject_invalid_split_before_writing(tmp_path, size):
    # Kein write() bei nichtpositiver Größe. Nur die Eingangsprüfung testen.
    with pytest.raises((ValueError, Tres0rError)):
        with c.atomic_output(tmp_path / "set", split=size):
            pytest.fail(f"Ungültige Teilgröße {size} beim Öffnen zugelassen")
    assert not list(tmp_path.iterdir())
