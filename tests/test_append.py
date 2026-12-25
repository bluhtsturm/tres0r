import io
import json
import os
import shutil

import pytest

from tres0r import container, keys, segments
from tres0r.cli import main
from tres0r.errors import FormatError, IntegrityError, Tres0rError
from tres0r.sign import SignatureError
from tres0r.mount import ContainerFS
from tres0r.progress import CancelToken, Monitor

from conftest import FAST, PASSWORD, snapshot


def pack(sources, out, **kw):
    return container.create(sources, out, PASSWORD, FAST, **kw).path


@pytest.fixture
def work(tmp_path):
    (tmp_path / "alt").mkdir()
    (tmp_path / "alt" / "notiz.txt").write_text("erste Fassung")
    (tmp_path / "alt" / "bild.bin").write_bytes(os.urandom(200_000))
    (tmp_path / "neu").mkdir()
    (tmp_path / "neu" / "notiz.txt").write_text("zweite Fassung, länger", encoding="utf-8")
    (tmp_path / "neu" / "extra.txt").write_text("extra")
    out = pack([tmp_path / "alt" / "notiz.txt", tmp_path / "alt" / "bild.bin"], tmp_path / "c.tres0r")
    return tmp_path, out


def add(out, *paths, **kw):
    return container.append(out, [str(p) for p in paths], PASSWORD, **kw)


def test_append_keeps_existing_bytes_and_newer_wins(work):
    tmp, out = work
    before = out.read_bytes()
    header_len = container.inspect(out).header_len
    result = add(out, tmp / "neu" / "notiz.txt", tmp / "neu" / "extra.txt")
    after = out.read_bytes()
    assert result.segment == 1 and result.entries == 2 and result.added == len(after) - len(before)
    assert after[header_len:len(before)] == before[header_len:]  # Bestand unberührt
    assert len(after[:header_len]) == header_len and after[:header_len] != before[:header_len]  # nur Flag + MAC
    assert container.inspect(out).segmented
    listing = {e.name: e.segment for e in container.list_contents(out, PASSWORD)}
    assert listing == {"bild.bin": 0, "notiz.txt": 1, "extra.txt": 1}
    checked = container.verify(out, PASSWORD)
    assert checked.segments == 2 and checked.files == 4
    container.extract(out, tmp / "z", PASSWORD)
    assert (tmp / "z" / "notiz.txt").read_text(encoding="utf-8") == "zweite Fassung, länger"
    assert sorted(os.listdir(tmp / "z")) == ["bild.bin", "extra.txt", "notiz.txt"]
    container.extract(out, tmp / "nur", PASSWORD, only=["notiz.txt"])
    assert (tmp / "nur" / "notiz.txt").read_text(encoding="utf-8") == "zweite Fassung, länger"
    fs = ContainerFS(out, PASSWORD)
    assert fs.open("/notiz.txt").read(0, 100) == b"zweite Fassung, l\xc3\xa4nger"
    fs.close()


def _deep_tree(base, levels=300):
    path = base / "T"
    path.mkdir(parents=True)
    for _ in range(levels):
        path = path / "a"
        path.mkdir()
    (path / "x").write_text(base.name)
    return path


@pytest.fixture
def low_recursion_limit():
    """Rekursionsgrenze knapp über der aktuellen Tiefe: 300 Ebenen genügen dann als Beweis
    (macOS erlaubt nur 1024 Zeichen pro Pfad, ~1000 Ebenen gingen dort gar nicht)."""
    import sys

    depth, frame = 0, sys._getframe()
    while frame is not None:
        depth, frame = depth + 1, frame.f_back
    limit = sys.getrecursionlimit()
    yield lambda: sys.setrecursionlimit(depth + 150)
    sys.setrecursionlimit(limit)


@pytest.mark.skipif(os.name != "posix", reason="tiefe Pfade (Windows: MAX_PATH)")
def test_merge_of_deep_trees_needs_no_recursion(tmp_path, low_recursion_limit):
    """Fund: Ein Ordnerbaum mit ~1000 Ebenen, der in zwei Segmenten vorkam, endete beim
    Entpacken in einem RecursionError (Traceback) – im Zusammenführen und, bis Python 3.12,
    im Aufräumen des leeren Ordnergerüsts (shutil.rmtree ist dort rekursiv, auch mit
    ignore_errors)."""
    _deep_tree(tmp_path / "alt")
    _deep_tree(tmp_path / "neu")
    low_recursion_limit()
    container._merge_tree(tmp_path / "neu", tmp_path / "alt")
    container._rmtree(tmp_path / "neu", ignore_errors=True)  # bleibt: das leere Gerüst
    deepest = tmp_path / "alt" / "T" / "/".join(["a"] * 300) / "x"
    assert deepest.read_text() == "neu" and not (tmp_path / "neu").exists()


@pytest.mark.skipif(os.name != "posix", reason="tiefe Pfade (Windows: MAX_PATH), Symlinks")
def test_iterative_rmtree(tmp_path, low_recursion_limit):
    """Der Ersatz für shutil.rmtree vor Python 3.13 – hier direkt, damit er unter jeder
    Version geprüft wird."""
    outside = tmp_path / "draussen"
    outside.mkdir()
    (outside / "bleibt.txt").write_text("x")
    deepest = _deep_tree(tmp_path / "weg")
    os.symlink(outside, deepest / "link")  # wird entfernt, nicht verfolgt
    os.symlink("fehlt", tmp_path / "weg" / "kaputt")
    os.symlink(outside, tmp_path / "zeiger")
    with pytest.raises(OSError):  # wie shutil.rmtree: einen Symlink als Wurzel nie verfolgen
        container._rmtree_iterative(str(tmp_path / "zeiger"), False)
    container._rmtree_iterative(str(tmp_path / "zeiger"), True)
    assert (outside / "bleibt.txt").exists()
    low_recursion_limit()
    container._rmtree_iterative(str(tmp_path / "weg"), False)
    assert not (tmp_path / "weg").exists() and (outside / "bleibt.txt").exists()
    container._rmtree_iterative(str(tmp_path / "weg"), True)  # fehlt schon: still
    with pytest.raises(FileNotFoundError):
        container._rmtree_iterative(str(tmp_path / "weg"), False)


def test_diff_and_type_change_across_segments(work):
    tmp, out = work
    ordner = tmp / "wechsel" / "notiz.txt"
    ordner.mkdir(parents=True)
    (ordner / "innen.txt").write_text("jetzt ein Ordner")
    add(out, ordner)
    container.extract(out, tmp / "z", PASSWORD)
    assert (tmp / "z" / "notiz.txt").is_dir() and (tmp / "z" / "notiz.txt" / "innen.txt").exists()
    assert container.diff(out, [tmp / "alt" / "bild.bin", ordner], PASSWORD).identical
    from tres0r import payload

    if payload.zstd_backend() is not None:
        compressed = add(out, tmp / "neu" / "extra.txt", compress=True)
        assert compressed.segment == 2 and container.verify(out, PASSWORD).segments == 3


def test_segment_signatures(work):
    tmp, out = work
    signer = keys.generate_signing_key()
    other = keys.generate_signing_key()
    signed = pack([tmp / "alt" / "notiz.txt"], tmp / "s.tres0r", sign_with=signer)
    add(signed, tmp / "neu" / "extra.txt", sign_with=signer)
    assert container.verify(signed, PASSWORD, signers=[signer.public_key()]).segments == 2
    add(signed, tmp / "neu" / "notiz.txt", sign_with=other)
    with pytest.raises(SignatureError):
        container.verify(signed, PASSWORD, signers=[signer.public_key()])
    assert container.verify(signed, PASSWORD, signers=[signer.public_key(), other.public_key()]).signer
    add(signed, tmp / "alt" / "bild.bin")  # unsigniertes Segment
    with pytest.raises(SignatureError):
        container.extract(signed, tmp / "z", PASSWORD, signers=[signer.public_key(), other.public_key()])
    assert not (tmp / "z").exists() or os.listdir(tmp / "z") == []
    container.verify(signed, PASSWORD)  # ohne Anforderung: in Ordnung


def test_truncation_to_older_state_is_detected(work):
    tmp, out = work
    original = out.stat().st_size
    add(out, tmp / "neu" / "notiz.txt")
    after_first = out.stat().st_size
    add(out, tmp / "neu" / "extra.txt")
    for size in (after_first, original):  # an alter Tabelle bzw. am Originalende abschneiden
        copy = tmp / f"kurz-{size}.tres0r"
        copy.write_bytes(out.read_bytes()[:size])
        with pytest.raises((FormatError, IntegrityError)):
            container.verify(copy, PASSWORD)


def test_table_tampering_and_transplant(work):
    tmp, out = work
    add(out, tmp / "neu" / "extra.txt")
    raw = bytearray(out.read_bytes())
    raw[-30] ^= 1
    broken = tmp / "t.tres0r"
    broken.write_bytes(bytes(raw))
    with pytest.raises(IntegrityError):
        container.verify(broken, PASSWORD)
    # Tabelle eines anderen Containers mit gleichem Schlüssel? AAD bindet an die Stream-Nonce
    table_len = int.from_bytes(out.read_bytes()[-12:-8], "big") + 16 + 12
    other = pack([tmp / "alt" / "notiz.txt"], tmp / "o.tres0r")
    add(other, tmp / "neu" / "extra.txt")
    mixed = tmp / "m.tres0r"
    mixed.write_bytes(out.read_bytes()[:-table_len] + other.read_bytes()[-table_len:])
    with pytest.raises((IntegrityError, FormatError)):
        container.verify(mixed, PASSWORD)


def test_cancelled_append_restores_original(work):
    tmp, out = work
    (tmp / "gross").mkdir()
    for i in range(5):
        (tmp / "gross" / f"{i}.bin").write_bytes(os.urandom(100_000))
    before = out.read_bytes()
    token = CancelToken()
    monitor = Monitor(lambda e: token.cancel() if e.phase == "packen" and e.item and e.item.endswith("2.bin")
                      else None, cancel=token, interval=0)
    from tres0r.errors import Cancelled
    with pytest.raises(Cancelled):
        container.append(out, [tmp / "gross"], PASSWORD, progress=monitor)
    assert out.read_bytes() == before and not segments.journal_path(out).exists()


def test_repair_after_power_loss_with_journal(work):
    tmp, out = work
    before = out.read_bytes()
    segments.write_journal(out, len(before), before[:container.inspect(out).header_len])
    with open(out, "ab") as f:
        f.write(os.urandom(70_000))  # halb geschriebenes Segment
    with pytest.raises(FormatError, match="repair"):
        container.verify(out, PASSWORD)
    assert container.inspect(out).interrupted
    result = container.repair(out, PASSWORD)
    assert "zurückgesetzt" in result.action and out.read_bytes() == before
    assert not segments.journal_path(out).exists()
    container.verify(out, PASSWORD)


def test_repair_completes_when_table_was_written(work):
    tmp, out = work
    header_len = container.inspect(out).header_len
    original_header = out.read_bytes()[:header_len]
    size = out.stat().st_size
    add(out, tmp / "neu" / "extra.txt")
    raw = bytearray(out.read_bytes())
    raw[:header_len] = original_header  # Absturz vor dem Umstellen des Headers
    out.write_bytes(bytes(raw))
    segments.write_journal(out, size, original_header)
    assert "abgeschlossen" in container.repair(out, PASSWORD).action
    assert container.verify(out, PASSWORD).segments == 2


def _crash_before_invalidating(out, tmp):
    """Zwei Anhänge; beim zweiten Absturz nach der neuen Tabelle, vor dem Entwerten der alten."""
    add(out, tmp / "neu" / "notiz.txt")
    size = out.stat().st_size  # Ende der Tabelle nach Segment 1
    add(out, tmp / "neu" / "extra.txt")
    with open(out, "r+b") as f:
        f.seek(size - len(segments.MAGIC))
        f.write(segments.MAGIC)  # Kennung der alten Tabelle ist noch da
    return size


def test_repair_invalidates_table_a_crash_left_valid(work):
    """Fund: Nach einem Absturz zwischen neuer Segmenttabelle und dem Entwerten der alten
    meldete 'repair' "in Ordnung" – die alte Tabelle blieb gültig, Abschneiden auf den
    älteren Stand ergab wieder einen gültigen Container."""
    tmp, out = work
    size = _crash_before_invalidating(out, tmp)
    segments.write_journal(out, size, None)
    older = tmp / "abgeschnitten.tres0r"
    older.write_bytes(out.read_bytes()[:size])
    assert container.verify(older, PASSWORD).segments == 2  # die Lücke
    assert "1 ältere Segmenttabelle(n) entwertet" in container.repair(out, PASSWORD).action
    assert not segments.journal_path(out).exists() and container.verify(out, PASSWORD).segments == 3
    older.write_bytes(out.read_bytes()[:size])
    with pytest.raises(FormatError, match="Segmenttabelle fehlt"):
        container.verify(older, PASSWORD)
    assert container.repair(out, PASSWORD).action == "Container ist in Ordnung."


def test_next_append_invalidates_tables_a_crash_left_valid(work):
    tmp, out = work
    size = _crash_before_invalidating(out, tmp)  # ohne repair: der Container liest sich normal
    add(out, tmp / "alt" / "notiz.txt")
    assert out.read_bytes()[size - len(segments.MAGIC):size] == bytes(len(segments.MAGIC))
    assert container.verify(out, PASSWORD).segments == 4


def test_repair_without_journal_finds_last_table(work):
    tmp, out = work
    add(out, tmp / "neu" / "notiz.txt")
    good = out.read_bytes()
    with open(out, "ab") as f:
        f.write(os.urandom(50_000))  # zweites Anhängen abgebrochen, Journal verloren
    with pytest.raises(FormatError):
        container.verify(out, PASSWORD)
    assert "gekürzt" in container.repair(out, PASSWORD).action
    assert out.read_bytes() == good and container.verify(out, PASSWORD).segments == 2


def test_key_changes_after_append(work):
    tmp, out = work
    add(out, tmp / "neu" / "extra.txt")
    ident = keys.generate_identity()
    container.add_keys(out, PASSWORD, recipients=[ident.public_key()])  # Header wird länger
    assert container.verify(out, keys.Credentials(identities=[ident])).segments == 2
    container.change_password(out, PASSWORD, "neu")
    assert {e.name for e in container.list_contents(out, "neu")} == {"notiz.txt", "bild.bin", "extra.txt"}


def test_salvage_segmented(work):
    tmp, out = work
    add(out, tmp / "neu" / "extra.txt")
    raw = bytearray(out.read_bytes())
    raw[-30] ^= 1  # Tabelle kaputt
    out.write_bytes(bytes(raw))
    result = container.salvage(out, tmp / "rettung", PASSWORD)
    assert any("Segmenttabelle" in n for n in result.notes)
    assert (tmp / "rettung" / "bild.bin").read_bytes() == (tmp / "alt" / "bild.bin").read_bytes()


def test_append_refusals(work, tmp_path):
    tmp, out = work
    split = pack([tmp / "alt"], tmp / "teile.tres0r", split=1 << 20)
    with pytest.raises(Tres0rError, match="aufgeteilte"):
        add(split, tmp / "neu")
    raw = tmp / "roh.tres0r"
    with container.atomic_output(raw) as f:
        container.encrypt_stream(io.BytesIO(b"x"), f, PASSWORD, FAST)
    with pytest.raises(Tres0rError, match="Rohdaten"):
        add(raw, tmp / "neu")
    add(out, tmp / "neu" / "extra.txt")
    with pytest.raises(Tres0rError, match="Pipe"):
        container.extract_stream(io.BytesIO(out.read_bytes()), tmp / "p", PASSWORD)
    segments.write_journal(out, out.stat().st_size - 10, None)
    with open(out, "ab") as f:
        f.write(b"x")
    with pytest.raises(FormatError, match="repair"):
        add(out, tmp / "neu" / "notiz.txt")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="keine FIFOs")
def test_cli_append_reports_skipped_fifo(work, capsys):
    """Fund: eine FIFO im angehängten Ordner ließ 'append' mit "too many values to
    unpack" abbrechen (Plan.skipped enthält Pfade, keine Paare)."""
    tmp, out = work
    os.mkfifo(tmp / "neu" / "rohr")
    pw = tmp / "pw"
    pw.write_text(PASSWORD + "\n")
    code = main(["append", str(out), str(tmp / "neu"), "--password-file", str(pw), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0 and data["segment"] == 1
    assert any("rohr" in w for w in data["warnings"])
    result = container.append(out, [str(tmp / "neu")], PASSWORD)
    assert result.skipped == [str(tmp / "neu" / "rohr")]


def test_cli_append_repair_info(work, capsys):
    tmp, out = work
    pw = tmp / "pw"
    pw.write_text(PASSWORD + "\n")
    assert main(["append", str(out), str(tmp / "neu"), "--password-file", str(pw)]) == 0
    capsys.readouterr()
    assert main(["info", str(out), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["segmented"] is True
    assert main(["verify", str(out), "--password-file", str(pw), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["segments"] == 2
    shutil.copy(out, tmp / "kopie.tres0r")
    assert main(["repair", str(tmp / "kopie.tres0r"), "--password-file", str(pw), "--json"]) == 0
    assert "in Ordnung" in json.loads(capsys.readouterr().out)["action"]
    assert snapshot(tmp / "neu") == snapshot(tmp / "neu")


# --- Journal gehört zu genau einem Container ----------------------------------
def _old_journal(path, size, header):
    """So schrieben Versionen bis 1.3.1 das Journal (ohne Stream-Nonce)."""
    segments.journal_path(path).write_text(json.dumps({"size": size, "header": header and header.hex()}))


@pytest.mark.parametrize("fmt", ["neu", "bis 1.3.1", "bis 1.3.1, schon segmentiert"])
@pytest.mark.parametrize("how", ["ueberschrieben", "geloescht", "hineinkopiert"])
def test_leftover_journal_never_touches_a_new_container(work, fmt, how):
    """Fund (Datenverlust): Nach einem Stromausfall beim Anhängen blieb das Journal liegen. Ein
    neuer Container gleichen Namens galt als "unterbrochen", und das empfohlene 'repair' kürzte
    ihn auf die Größe des alten und schrieb dessen Kopf hinein – das neue Backup war verloren."""
    tmp, out = work
    before = out.read_bytes()
    header = before[:container.inspect(out).header_len]
    old_nonce = header[10:26]
    big = tmp / "wichtig.bin"
    big.write_bytes(os.urandom(300_000))
    fresh = pack([big], tmp / "frisch.tres0r")
    if how == "geloescht":
        out.unlink()

    def leave_journal():
        if fmt == "neu":
            segments.write_journal(out, len(before), header, old_nonce)
        else:
            _old_journal(out, len(before), header if fmt == "bis 1.3.1" else None)
    leave_journal()
    if how == "hineinkopiert":  # ohne tres0r ersetzt: das Journal bleibt liegen
        shutil.copy(fresh, out)
    else:
        pack([big], out, overwrite=how == "ueberschrieben")
        assert not segments.journal_path(out).exists()  # beschrieb die ersetzte Datei
        leave_journal()  # auch wenn es doch liegen bliebe
    content = out.read_bytes()
    assert not container.inspect(out).interrupted
    container.verify(out, PASSWORD)
    with pytest.raises(Tres0rError):
        container.repair(out, PASSWORD)
    assert out.read_bytes() == content
    container.change_password(out, PASSWORD, "neues-passwort")  # war gesperrt
    container.verify(out, "neues-passwort")


def test_repair_checks_the_old_state_before_cutting(work):
    """repair kürzte zuerst und merkte erst danach, dass das Journal nicht passt."""
    tmp, out = work
    header_len = container.inspect(out).header_len
    nonce = out.read_bytes()[10:26]
    with open(out, "ab") as f:
        f.write(os.urandom(5000))
    content = out.read_bytes()
    wrong_mac = content[:header_len - 1] + bytes([content[header_len - 1] ^ 1])  # kippen: "\0" stand dort schon mal
    for header in (b"zu kurz", b"\0" * header_len, wrong_mac):
        segments.write_journal(out, header_len + 10, header, nonce)
        with pytest.raises(FormatError, match="nichts verändert"):
            container.repair(out, PASSWORD)
        assert out.read_bytes() == content
    # schon segmentiert, Journal-Größe zeigt mitten ins Segment: letzte gültige Tabelle statt blind kürzen
    other = pack([tmp / "alt" / "bild.bin"], tmp / "d.tres0r")
    add(other, tmp / "neu" / "extra.txt")
    good = other.read_bytes()
    with open(other, "ab") as f:
        f.write(os.urandom(5000))
    segments.write_journal(other, len(good) - 100, None, good[10:26])
    assert "letzten gültigen Stand" in container.repair(other, PASSWORD).action
    assert other.read_bytes() == good


@pytest.mark.skipif(os.name != "posix", reason="Symlinks")
def test_journal_next_to_the_real_file(work):
    """Über einen Symlink angehängt: Das Journal lag neben dem Link – unter dem echten Namen
    fiel der Abbruch nicht auf."""
    tmp, out = work
    (tmp / "links").mkdir()
    link = tmp / "links" / "l.tres0r"
    link.symlink_to(out)
    assert segments.journal_path(link) == segments.journal_path(out)


@pytest.mark.skipif(os.name != "posix", reason="RLIMIT_FSIZE")
def test_full_disk_rolls_back(work):
    """Fund: War der Datenträger beim Leeren des Schreibpuffers voll, scheiterte in der
    Fehlerbehandlung das Leeren noch einmal – der Container blieb halb beschrieben liegen."""
    import resource
    import signal

    tmp, out = work
    before = out.read_bytes()
    probe = tmp / "probe.tres0r"
    probe.write_bytes(before)
    growth = container.append(probe, [tmp / "neu"], PASSWORD).added
    old_handler = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    try:
        for room in {0, 1, 100, 8000, growth // 2, growth - 150, growth - 1}:
            resource.setrlimit(resource.RLIMIT_FSIZE, (len(before) + room, hard))
            with pytest.raises(OSError):
                container.append(out, [tmp / "neu"], PASSWORD, check_space=False)
            resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
            assert out.read_bytes() == before and not segments.journal_path(out).exists(), room
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
        signal.signal(signal.SIGXFSZ, old_handler)
    add(out, tmp / "neu")


# --- Ansicht über Segmente ------------------------------------------------------
def test_folder_replaced_by_file_hides_its_old_content(tmp_path):
    """Fund: War ein Ordner im neueren Segment eine Datei, zeigten 'list' und 'diff' seinen
    alten Inhalt weiter an – 'unpack' und 'mount' nicht. 'diff' meldete ihn als "entfernt"."""
    item = tmp_path / "n"
    (item / "tief").mkdir(parents=True)
    (item / "tief" / "innen.txt").write_text("i")
    (tmp_path / "n.txt").write_text("bleibt")  # gleicher Anfang, aber nicht darunter
    out = pack([item, tmp_path / "n.txt"], tmp_path / "c.tres0r")
    shutil.rmtree(item)
    item.write_text("jetzt Datei")
    add(out, item)
    assert sorted(e.name for e in container.list_contents(out, PASSWORD)) == ["n", "n.txt"]
    assert container.diff(out, [item, tmp_path / "n.txt"], PASSWORD).identical
    container.extract(out, tmp_path / "z", PASSWORD)
    fs = ContainerFS(out, PASSWORD)
    assert sorted(os.listdir(tmp_path / "z")) == fs.listdir("/") == ["n", "n.txt"]
    fs.close()


@pytest.mark.parametrize("signed", [False, True])
def test_only_does_not_bring_back_replaced_content(tmp_path, signed):
    """Fund: 'unpack --only n/alt.txt' lieferte die alte Datei noch, obwohl ein neueres Segment den
    Ordner "n" durch eine Datei ersetzt hatte und 'list' sie nicht mehr zeigte."""
    root = tmp_path / "P"
    (root / "n").mkdir(parents=True)
    (root / "n" / "alt.txt").write_text("alt")
    (root / "bleibt.txt").write_text("bleibt")
    key = keys.generate_signing_key()
    options = {"signers": [key.public_key()]} if signed else {}
    out = pack([root], tmp_path / "c.tres0r", sign_with=key)
    shutil.rmtree(root / "n")
    (root / "n").write_text("jetzt Datei")
    add(out, root, sign_with=key)
    for pattern in ("P/n/alt.txt", "P/n/*", "*/alt.txt"):
        with pytest.raises(Tres0rError, match="Kein Eintrag passt"):
            container.extract(out, tmp_path / "leer", PASSWORD, only=[pattern], **options)
        assert os.listdir(tmp_path / "leer") == []
    result = container.extract(out, tmp_path / "z", PASSWORD, only=["*.txt"], **options)
    assert snapshot(tmp_path / "z") == {"P": None, "P/bleibt.txt": b"bleibt"}
    assert result.entries == 2  # in beiden Segmenten; alt.txt zählt nicht mehr
    container.extract(out, tmp_path / "n", PASSWORD, only=["P/n"], **options)
    assert (tmp_path / "n" / "P" / "n").read_text() == "jetzt Datei"


def test_merged_folders_keep_their_time(tmp_path):
    """Fund: Ordner, die in mehreren Segmenten vorkommen, bekamen beim Entpacken die aktuelle Zeit."""
    folder = tmp_path / "P" / "unter"
    folder.mkdir(parents=True)
    (folder / "a").write_text("a")
    for path in (folder, tmp_path / "P"):
        os.utime(path, (1_000_000_000, 1_000_000_000))
    out = pack([tmp_path / "P"], tmp_path / "c.tres0r")
    (folder / "b").write_text("b")
    for path in (folder, tmp_path / "P"):
        os.utime(path, (1_100_000_000, 1_100_000_000))
    add(out, tmp_path / "P")
    container.extract(out, tmp_path / "z", PASSWORD)
    for path in (tmp_path / "z" / "P", tmp_path / "z" / "P" / "unter"):
        assert int(path.stat().st_mtime) == 1_100_000_000
    assert sorted(os.listdir(tmp_path / "z" / "P" / "unter")) == ["a", "b"]
