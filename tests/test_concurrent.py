"""Zwei Vorgänge ändern denselben Container: Beide meldeten Erfolg, danach fehlte eine Änderung
oder der Container war zerstört."""
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from tres0r import container, keys, locking, segments, volumes
from tres0r.cli import main
from tres0r.errors import FormatError, Tres0rError
from tres0r.header2 import HeaderV2
from tres0r.mount import ContainerFS

from conftest import FAST, PASSWORD, snapshot

HERE = Path(__file__).resolve().parent


@pytest.fixture
def packed(tmp_path):
    (tmp_path / "a").write_text("a")
    return container.create([tmp_path / "a"], tmp_path / "c.tres0r", PASSWORD, FAST).path


def segment_count(out):
    with container._open_segments(Path(out), PASSWORD) as segments_:
        return len(segments_)


def leftovers(folder):
    return [name for name in os.listdir(folder) if ".tres0r-" in name or name.endswith((".partial", ".alt"))]


OPERATIONS = {
    "append": lambda out, extra: container.append(out, [extra], PASSWORD),
    "passwd": lambda out, extra: container.change_password(out, PASSWORD, "neu", params=FAST),
    "add_keys": lambda out, extra: container.add_keys(out, PASSWORD, password="zweites", params=FAST),
    "add_threshold": lambda out, extra: container.add_threshold(out, PASSWORD, 2, 3),
    "remove_key": lambda out, extra: container.remove_key(out, PASSWORD, 1),
    "repair": lambda out, extra: container.repair(out, PASSWORD),
    "upgrade": lambda out, extra: container.upgrade(out, PASSWORD),
    "pack --force": lambda out, extra: container.create([extra], out, PASSWORD, FAST, overwrite=True),
    "encrypt --force": lambda out, extra: container.atomic_output(out, overwrite=True).__enter__(),
}


@pytest.mark.parametrize("name", OPERATIONS)
def test_second_change_is_refused_and_harms_nothing(tmp_path, packed, name):
    extra = tmp_path / "b"
    extra.write_text("b")
    before = packed.read_bytes()
    with locking.exclusive(packed):
        with pytest.raises(Tres0rError, match="anderen tres0r-Vorgang"):
            OPERATIONS[name](packed, extra)
        assert container.verify(packed, PASSWORD).files == 1  # Lesen geht weiterhin
    assert packed.read_bytes() == before and leftovers(tmp_path) == []


@pytest.mark.parametrize("name", ["append", "passwd", "add_keys", "pack --force"])
def test_lock_is_released_after_success_and_failure(tmp_path, packed, name):
    extra = tmp_path / "b"
    extra.write_text("b")
    with pytest.raises((Tres0rError, OSError)):
        container.append(packed, [tmp_path / "fehlt"], PASSWORD)
    OPERATIONS[name](packed, extra)
    assert leftovers(tmp_path) == []
    with locking.exclusive(packed):
        pass


def test_one_lock_for_all_names_of_a_container(tmp_path):
    (tmp_path / "gross").write_bytes(os.urandom(2_500_000))
    out = container.create([tmp_path / "gross"], tmp_path / "s", PASSWORD, FAST, split=1 << 20).path
    expected = tmp_path / ".s.tres0r-lock"
    assert locking.lock_path(out) == locking.lock_path(volumes.part_name(out, 2)) == expected
    with locking.exclusive(volumes.part_name(out, 1)), pytest.raises(Tres0rError, match="anderen"):
        container.change_password(out, PASSWORD, "neu", params=FAST)
    link = tmp_path / "ordner" / "link"
    link.parent.mkdir()
    (tmp_path / "einzeln").write_bytes(b"x")
    try:
        link.symlink_to(tmp_path / "einzeln")
    except OSError:
        pytest.skip("Symlinks nicht erlaubt")
    assert locking.lock_path(link).name == ".einzeln.tres0r-lock"
    assert os.path.samefile(locking.lock_path(link).parent, tmp_path)


def test_leftover_lock_file_blocks_nothing(tmp_path, packed):
    """Nach einem Absturz liegt die Sperrdatei noch da – die Sperre selbst endete mit dem Prozess."""
    lock = locking.lock_path(packed)
    lock.write_bytes(b"")
    assert not locking.busy(packed)
    container.append(packed, [tmp_path / "a"], PASSWORD)
    assert not lock.exists()


def test_lock_file_is_never_packed(tmp_path):
    folder = tmp_path / "P"
    folder.mkdir()
    (folder / "a").write_text("a")
    out = folder / "c.tres0r"
    container.create([folder], out, PASSWORD, FAST)
    locking.lock_path(out).write_bytes(b"")
    container.create([folder], out, PASSWORD, FAST, overwrite=True)
    assert [e.name for e in container.list_contents(out, PASSWORD)] == ["P", "P/a"]


def test_no_lock_support_is_not_an_error(tmp_path, packed, monkeypatch):
    """Dateisysteme ohne Sperren (manche Netzlaufwerke, FUSE): weiter wie bisher, nichts bleibt liegen."""
    monkeypatch.setattr(locking, "_lock", lambda fd: False)
    container.append(packed, [tmp_path / "a"], PASSWORD)
    assert container.verify(packed, PASSWORD).files == 2 and leftovers(tmp_path) == []


def test_running_append_is_not_called_interrupted(tmp_path, packed, capsys):
    """Während jemand anhängt, liegt ein Journal da. 'repair' war dann der falsche Rat."""
    with open(packed, "rb") as f:
        header = container.read_header(f)
    size = packed.stat().st_size
    segments.write_journal(packed, size, header.to_bytes(), header.stream_nonce)
    with open(packed, "ab") as f:
        f.write(b"halb fertig")
    with locking.exclusive(packed):
        with pytest.raises(Tres0rError, match="anderen tres0r-Vorgang"):
            container.verify(packed, PASSWORD)
        with pytest.raises(Tres0rError, match="anderen tres0r-Vorgang"):
            ContainerFS(packed, PASSWORD)
        assert not container.inspect(packed).interrupted
    with pytest.raises(FormatError, match="unterbrochen"):
        container.verify(packed, PASSWORD)
    assert container.inspect(packed).interrupted


def swap_file(path, data):
    """Den Container so ersetzen, wie es ein anderes Programm ohne unsere Sperre täte."""
    new = path.with_name("neu")
    new.write_bytes(data)
    os.replace(new, path)


@pytest.mark.skipif(os.name == "nt", reason="Windows ersetzt keine geöffnete Datei")
@pytest.mark.parametrize("name", ["append", "passwd", "add_keys"])
def test_foreign_change_during_key_derivation_is_noticed(tmp_path, packed, monkeypatch, name):
    """Ohne Sperre (altes tres0r, Netzlaufwerk, Synchronisierung): Der neue Kopf stammte vom alten
    Container, der Inhalt vom neuen – unlesbar, bei "Erfolg"."""
    extra = tmp_path / "b"
    extra.write_text("b")
    other = container.create([extra], tmp_path / "anderer.tres0r", "x", FAST, recipients=[
        keys.generate_identity().public_key()]).path.read_bytes()
    real = HeaderV2.unlock

    def unlock(self, credentials):
        result = real(self, credentials)
        swap_file(packed, other)
        return result
    with monkeypatch.context() as patched:
        patched.setattr(HeaderV2, "unlock", unlock)
        with pytest.raises(Tres0rError, match="nichts gespeichert"):
            OPERATIONS[name](packed, extra)
    assert packed.read_bytes() == other
    assert container.verify(packed, "x").files == 1 and not segments.journal_path(packed).exists()


def test_file_that_appears_while_packing_is_kept(tmp_path, monkeypatch):
    """Ohne --force darf auch ein Ziel nicht überschrieben werden, das erst während des Packens entsteht."""
    (tmp_path / "a").write_text("a")
    out = tmp_path / "c.tres0r"
    real = container._write_tar_payload

    def write(*args, **kw):
        out.write_text("inzwischen etwas anderes")
        return real(*args, **kw)
    monkeypatch.setattr(container, "_write_tar_payload", write)
    with pytest.raises(Tres0rError, match="existiert bereits"):
        container.create([tmp_path / "a"], out, PASSWORD, FAST)
    assert out.read_text() == "inzwischen etwas anderes" and leftovers(tmp_path) == []


def test_threads_of_one_program_exclude_each_other(tmp_path, packed):
    started, results = threading.Event(), []

    def hold():
        with locking.exclusive(packed):
            started.set()
            time.sleep(0.3)
    thread = threading.Thread(target=hold)
    thread.start()
    started.wait(10)
    try:
        container.append(packed, [tmp_path / "a"], PASSWORD)
    except Tres0rError as e:
        results.append(str(e))
    thread.join()
    assert results and "anderen tres0r-Vorgang" in results[0]


WORKER = """
import sys, time
sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[2])
from conftest import PASSWORD
from tres0r import container, keys
from tres0r.errors import Tres0rError
out, extra, kind, start = sys.argv[3:7]
time.sleep(max(0, float(start) - time.time()))
try:
    if kind == "append":
        container.append(out, [extra], PASSWORD)
    else:
        container.add_keys(out, PASSWORD, recipients=[keys.generate_identity().public_key()])
    print("ok")
except Tres0rError as e:
    print("belegt" if "anderen tres0r-Vorgang" in str(e) else f"unerwartet: {e}")
"""


@pytest.mark.parametrize("kinds", [("append", "append"), ("schluessel1", "schluessel2"), ("append", "schluessel1")])
def test_real_processes_never_lose_a_reported_change(tmp_path, packed, kinds):
    for i in range(2):
        (tmp_path / f"extra{i}").write_text(str(i))
    for _ in range(3):
        slots, listed = len(container.inspect(packed).slots), segment_count(packed)
        start = time.time() + 1.0
        jobs = [subprocess.Popen([sys.executable, "-c", WORKER, str(HERE.parent), str(HERE), str(packed),
                                  str(tmp_path / f"extra{i}"), kind, str(start)], stdout=subprocess.PIPE, text=True)
                for i, kind in enumerate(kinds)]
        results = [job.communicate(timeout=60)[0].strip() for job in jobs]
        assert set(results) <= {"ok", "belegt"} and "ok" in results, results
        done = [kind for kind, result in zip(kinds, results) if result == "ok"]
        container.verify(packed, PASSWORD)
        assert len(container.inspect(packed).slots) == slots + sum(kind != "append" for kind in done)
        assert segment_count(packed) == listed + done.count("append")
    assert leftovers(tmp_path) == []


def test_cli_names_the_reason(tmp_path, packed, capsys):
    pw = tmp_path / "pw"
    pw.write_text(PASSWORD)
    with locking.exclusive(packed):
        code = main(["append", str(packed), str(tmp_path / "a"), "--password-file", str(pw)])
    assert code == 1 and "wird gerade von einem anderen tres0r-Vorgang geändert" in capsys.readouterr().err
    assert snapshot(tmp_path)["a"] == b"a"
