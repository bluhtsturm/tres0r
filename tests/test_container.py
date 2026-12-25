import os
import tarfile
import unicodedata

import pytest

from tres0r import container
from tres0r.errors import (
    Cancelled,
    FormatError,
    IntegrityError,
    Tres0rError,
    UnsafeArchive,
    WrongPassword,
)
from tres0r.kdf import LEVELS
from tres0r.stream import ENC_CHUNK_SIZE

from conftest import FAST, PASSWORD, make_tar, snapshot, write_raw_container

posix_only = pytest.mark.skipif(os.name != "posix", reason="nur POSIX")


def pack(sources, out, **kw):
    return container.create(sources, out, PASSWORD, FAST, **kw)


def leftovers(folder):
    return [n for n in os.listdir(folder) if n.startswith(".") and ("tres0r" in n or "partial" in n)]


# --- Roundtrip ------------------------------------------------------------
def test_roundtrip(tmp_path, sample_tree):
    out = tmp_path / "a.tres0r"
    result = pack(sample_tree, out)
    assert result.path == out and out.exists() and result.skipped == []

    dest = tmp_path / "ziel"
    names = container.extract(out, dest, PASSWORD).names
    assert names == ["Projekt", "einzeln.txt"]
    assert snapshot(dest / "Projekt") == snapshot(sample_tree[0])
    assert (dest / "einzeln.txt").read_bytes() == sample_tree[1].read_bytes()
    assert leftovers(dest) == []
    assert leftovers(tmp_path) == []


def test_list_and_inspect(tmp_path, sample_tree):
    out = tmp_path / "a.tres0r"
    pack(sample_tree, out)
    # NFC-normalisiert vergleichen (HFS+ unter macOS speichert Namen als NFD)
    names = {unicodedata.normalize("NFC", e.name) for e in container.list_contents(out, PASSWORD)}
    assert "Projekt/Überraschung ä ö ü ß.txt" in names
    assert "Projekt/leer" in names and "einzeln.txt" in names

    info = container.inspect(out)
    assert info.kdf == FAST and info.level is None and info.size == out.stat().st_size


def test_level_is_recorded(tmp_path, monkeypatch):
    # Echte Stufe, aber Argon2 durch Dummy ersetzt, damit der Test schnell bleibt.
    monkeypatch.setattr("tres0r.header2.derive_key", lambda pw, salt, p: bytes(32))
    src = tmp_path / "x.txt"
    src.write_text("x")
    out = tmp_path / "x.tres0r"
    container.create([src], out, PASSWORD, LEVELS["stark"])
    assert container.inspect(out).level == "stark"


def test_metadata_is_anonymized(tmp_path, sample_tree):
    out = tmp_path / "a.tres0r"
    pack(sample_tree, out)
    with container._open(out, PASSWORD) as op:
        _, _, data = op.stream()
        with tarfile.open(fileobj=data, mode="r|") as tar:
            for ti in tar:
                assert (ti.uid, ti.gid, ti.uname, ti.gname) == (0, 0, "", "")


def test_progress_reaches_total(tmp_path, sample_tree):
    calls = []
    pack(sample_tree, tmp_path / "a.tres0r", progress=lambda d, t: calls.append((d, t)))
    assert calls and calls[-1][0] == calls[-1][1] > 0
    assert all(d <= t for d, t in calls)

    calls.clear()
    container.extract(tmp_path / "a.tres0r", tmp_path / "z", PASSWORD, progress=lambda d, t: calls.append((d, t)))
    assert calls[-1][0] == calls[-1][1]


# --- Eingaben & Konflikte ---------------------------------------------------
def test_output_inside_source_is_excluded(tmp_path, sample_tree):
    root = sample_tree[0]
    out = root / "selbst.tres0r"
    pack([root], out)
    names = {e.name for e in container.list_contents(out, PASSWORD)}
    assert "Projekt/selbst.tres0r" not in names
    assert not any(n.endswith(".partial") for n in names)
    # Auch beim Überschreiben einer vorhandenen Datei
    pack([root], out, overwrite=True)
    names = {e.name for e in container.list_contents(out, PASSWORD)}
    assert "Projekt/selbst.tres0r" not in names


def test_dot_and_dotdot_sources_get_real_names(tmp_path, sample_tree, monkeypatch):
    """Fund: 'tres0r pack ..' legte alles unter '..' ab – der Container ließ sich
    danach nicht mehr entpacken (UnsafeArchive)."""
    root = sample_tree[0]
    monkeypatch.chdir(root / "Unterordner")
    for i, source in enumerate(["..", "tief/..", "."]):
        out = tmp_path / f"p{i}.tres0r"
        pack([source], out)
        names = [e.name for e in container.list_contents(out, PASSWORD)]
        expected = "Projekt" if source == ".." else "Unterordner"
        assert names[0] == expected and not any(".." in n.split("/") for n in names)
        container.extract(out, tmp_path / f"z{i}", PASSWORD)
        assert (tmp_path / f"z{i}" / expected).is_dir()
    assert container.plan_sources([".."]) == [(container.Path(".."), "Projekt")]


def test_duplicate_names_rejected(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "x.txt").write_text("1")
    (tmp_path / "b" / "x.txt").write_text("2")
    with pytest.raises(Tres0rError, match="heißen"):
        pack([tmp_path / "a" / "x.txt", tmp_path / "b" / "x.txt"], tmp_path / "o.tres0r")


def test_missing_source_and_existing_output(tmp_path):
    with pytest.raises(Tres0rError, match="Nicht gefunden"):
        pack([tmp_path / "gibtsnicht"], tmp_path / "o.tres0r")
    src = tmp_path / "s.txt"
    src.write_text("s")
    (tmp_path / "o.tres0r").write_text("alt")
    with pytest.raises(Tres0rError, match="existiert bereits"):
        pack([src], tmp_path / "o.tres0r")
    assert (tmp_path / "o.tres0r").read_text() == "alt"


def test_extract_conflict_leaves_existing_untouched(tmp_path, sample_tree):
    out = tmp_path / "a.tres0r"
    pack(sample_tree, out)
    dest = tmp_path / "ziel"
    dest.mkdir()
    (dest / "einzeln.txt").write_text("NICHT ÜBERSCHREIBEN")
    with pytest.raises(Tres0rError, match="existiert bereits"):
        container.extract(out, dest, PASSWORD)
    assert (dest / "einzeln.txt").read_text() == "NICHT ÜBERSCHREIBEN"
    assert sorted(os.listdir(dest)) == ["einzeln.txt"]


@posix_only
def test_special_files_are_skipped(tmp_path):
    folder = tmp_path / "mitfifo"
    folder.mkdir()
    (folder / "normal.txt").write_text("ok")
    os.mkfifo(folder / "rohr")
    result = pack([folder], tmp_path / "f.tres0r")
    assert result.skipped == [str(folder / "rohr")]


@posix_only
def test_internal_symlink_roundtrip(tmp_path):
    folder = tmp_path / "links"
    folder.mkdir()
    (folder / "ziel.txt").write_text("ziel")
    os.symlink("ziel.txt", folder / "verweis")
    pack([folder], tmp_path / "l.tres0r")
    container.extract(tmp_path / "l.tres0r", tmp_path / "raus", PASSWORD)
    link = tmp_path / "raus" / "links" / "verweis"
    assert link.is_symlink() and link.read_text() == "ziel"


# --- Abbruch & Aufräumen ----------------------------------------------------
def test_cancel_during_create_leaves_nothing(tmp_path, sample_tree):
    def cancel(done, total):
        if done > 100_000:
            raise Cancelled("stop")

    out = tmp_path / "abbruch.tres0r"
    with pytest.raises(Cancelled):
        pack(sample_tree, out, progress=cancel)
    assert not out.exists()
    assert leftovers(tmp_path) == []


# --- Falsches Passwort & Manipulation ---------------------------------------
@pytest.fixture
def packed(tmp_path, sample_tree):
    out = tmp_path / "a.tres0r"
    pack(sample_tree, out)
    return out


def assert_extract_fails(blob_path, dest, exc):
    dest.mkdir(exist_ok=True)
    before = sorted(os.listdir(dest))
    with pytest.raises(exc):
        container.extract(blob_path, dest, PASSWORD)
    assert sorted(os.listdir(dest)) == before  # nichts angelegt, kein Staging-Rest


def test_wrong_password_extract(packed, tmp_path):
    dest = tmp_path / "ziel"
    dest.mkdir()
    with pytest.raises(WrongPassword):
        container.extract(packed, dest, "falsch")
    assert os.listdir(dest) == []


@pytest.mark.parametrize("where", ["erster Chunk", "mittlerer Chunk", "letztes Byte"])
def test_payload_tampering(packed, tmp_path, where):
    raw = bytearray(packed.read_bytes())
    start = container.inspect(packed).header_len
    offset = {
        "erster Chunk": start + 10,
        "mittlerer Chunk": start + 2 * ENC_CHUNK_SIZE + 500,
        "letztes Byte": len(raw) - 1,
    }[where]
    raw[offset] ^= 0x01
    bad = tmp_path / "bad.tres0r"
    bad.write_bytes(bytes(raw))
    assert_extract_fails(bad, tmp_path / "ziel", IntegrityError)
    with pytest.raises(IntegrityError):
        container.verify(bad, PASSWORD)


@pytest.mark.parametrize("cut", ["ein Byte", "letzter Chunk", "halbe Datei"])
def test_truncation(packed, tmp_path, cut):
    raw = packed.read_bytes()
    payload_len = len(raw) - container.inspect(packed).header_len
    last_chunk = payload_len % ENC_CHUNK_SIZE or ENC_CHUNK_SIZE
    keep = {
        "ein Byte": len(raw) - 1,
        "letzter Chunk": len(raw) - last_chunk,
        "halbe Datei": len(raw) // 2,
    }[cut]
    bad = tmp_path / "bad.tres0r"
    bad.write_bytes(raw[:keep])
    assert_extract_fails(bad, tmp_path / "ziel", IntegrityError)


def test_appended_garbage(packed, tmp_path):
    bad = tmp_path / "bad.tres0r"
    bad.write_bytes(packed.read_bytes() + b"angehaengt")
    assert_extract_fails(bad, tmp_path / "ziel", IntegrityError)


# --- Bösartige Container (Absender kennt das Passwort) ----------------------
def _file(name, data=b"boese"):
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    return ti, data


def _link(name, target, kind=tarfile.SYMTYPE):
    ti = tarfile.TarInfo(name)
    ti.type = kind
    ti.linkname = target
    return ti, None


@pytest.mark.parametrize(
    "members",
    [
        [_file("../ausbruch.txt")],
        [_file("ok/../../ausbruch.txt")],
        [_link("link", "/etc/passwd")],
        [_link("link", "../../draussen")],
        [_link("hard", "/etc/passwd", tarfile.LNKTYPE)],
    ],
    ids=["dotdot", "dotdot-verschachtelt", "symlink-absolut", "symlink-raus", "hardlink-raus"],
)
def test_malicious_archives_are_refused(tmp_path, members, raw_writer):
    bad = tmp_path / "boese.tres0r"
    raw_writer(bad, make_tar(members))
    dest = tmp_path / "sandbox" / "ziel"
    dest.mkdir(parents=True)
    assert_extract_fails(bad, dest, UnsafeArchive)
    assert os.listdir(tmp_path / "sandbox") == ["ziel"]


def test_absolute_paths_stay_inside(tmp_path):
    """Absolute Pfade werden vom data-Filter relativ gemacht, nicht abgelehnt."""
    import uuid

    name = f"/tmp/tres0r-test-{uuid.uuid4().hex}.txt"  # tar-Namen sind immer POSIX-Pfade
    outside = os.path.abspath(name)  # unter Windows z. B. C:\tmp\...
    bad = tmp_path / "abs.tres0r"
    write_raw_container(bad, make_tar([_file(name)]))
    names = container.extract(bad, tmp_path / "z", PASSWORD).names
    assert not os.path.exists(outside)
    assert names and (tmp_path / "z" / names[0]).exists()


def test_setuid_bits_are_stripped(tmp_path, raw_writer):
    ti, data = _file("prog")
    ti.mode = 0o4777
    bad = tmp_path / "suid.tres0r"
    raw_writer(bad, make_tar([(ti, data)]))
    container.extract(bad, tmp_path / "z", PASSWORD)
    if os.name == "posix":
        mode = (tmp_path / "z" / "prog").stat().st_mode
        assert not mode & 0o4000 and not mode & 0o022


def _dir(name):
    ti = tarfile.TarInfo(name)
    ti.type, ti.mode = tarfile.DIRTYPE, 0o755
    return ti, None


@pytest.mark.parametrize(
    "members, message",
    [
        ([_link("h", "fehlt", tarfile.LNKTYPE)], "Ziel des Hardlinks 'h' fehlt"),
        ([_dir("d"), _link("h", "d", tarfile.LNKTYPE)], "zeigt auf keine Datei"),
        pytest.param([_file("a"), _file("a/b")], "kein Ordner", marks=posix_only),
        pytest.param([_link("a", "b"), _link("b", "a"), _file("a/x")], "kein Ordner", marks=posix_only),
    ],
    ids=["hardlink-ohne-ziel", "hardlink-auf-ordner", "datei-unter-datei", "symlink-schleife"],
)
def test_broken_structures_are_clean_format_errors(tmp_path, members, message, raw_writer):
    """Funde: Hardlink ohne Ziel endete in einem rohen KeyError (Traceback in der CLI),
    Einträge unter einer Datei/Symlink-Schleife in einem OSError mit Staging-Pfad."""
    bad = tmp_path / "kaputt.tres0r"
    raw_writer(bad, make_tar(members))
    dest = tmp_path / "ziel"
    with pytest.raises(FormatError, match=message):
        container.extract(bad, dest, PASSWORD)
    assert os.listdir(dest) == []


def _without_links(monkeypatch, *names):
    def refuse(*args, **kwargs):
        raise OSError(1314, "Links hier nicht möglich (simuliert)")
    for name in names:
        monkeypatch.setattr(os, name, refuse)


LINKED = [_file("P/a", b"inhalt"), _link("P/h", "P/a", tarfile.LNKTYPE), _link("P/s", "a"),
          _link("P/s-vorher", "z"), _link("P/s-ohne-ziel", "fehlt"), _file("P/z", b"spaet")]


@pytest.mark.parametrize("missing", [("link",), ("symlink",), ("link", "symlink")])
def test_links_fall_back_to_copies(tmp_path, raw_writer, monkeypatch, missing):
    """Fund: Konnte das Ziel keinen Link anlegen (FAT/exFAT ohne Hardlinks, Windows ohne
    Symlink-Recht), griff tarfiles Rückfall: Er filterte das Link-Ziel erneut ('P/a würde
    eine bereits entpackte Datei überschreiben') bzw. wollte im Datenstrom zurückspulen."""
    bad = tmp_path / "links.tres0r"
    raw_writer(bad, make_tar(LINKED))
    _without_links(monkeypatch, *missing)
    result = container.extract(bad, tmp_path / "z", PASSWORD)
    folder = tmp_path / "z" / "P"
    assert (folder / "h").read_bytes() == b"inhalt" and result.entries == len(LINKED)
    text = " ".join(result.warnings)
    assert ("1 Hardlink(s) als eigene Kopie" in text) == ("link" in missing)
    if "symlink" in missing:
        assert (folder / "s").read_bytes() == b"inhalt" and not (folder / "s").is_symlink()
        assert (folder / "s-vorher").read_bytes() == b"spaet"  # Ziel kam erst später im Archiv
        assert not os.path.lexists(folder / "s-ohne-ziel")
        assert "2 Symlink(s) als Kopie" in text and "1 Symlink(s) nicht angelegt" in text
        assert "P/s-ohne-ziel -> fehlt" in text
    elif os.name == "posix":
        assert os.readlink(folder / "s") == "a"
    assert leftovers(tmp_path / "z") == []


def test_salvage_reports_link_copies(tmp_path, raw_writer, monkeypatch):
    bad = tmp_path / "links.tres0r"
    raw_writer(bad, make_tar(LINKED))
    _without_links(monkeypatch, "link")
    result = container.salvage(bad, tmp_path / "z", PASSWORD)
    assert result.complete and (tmp_path / "z" / "P" / "h").read_bytes() == b"inhalt"
    assert any("Hardlink(s) als eigene Kopie" in note for note in result.notes)


@posix_only
def test_links_fall_back_to_copies_with_index_and_only(tmp_path, monkeypatch):
    src = tmp_path / "P"
    src.mkdir()
    (src / "a").write_text("inhalt")
    os.link(src / "a", src / "h")
    os.symlink("a", src / "s")
    out = pack([src], tmp_path / "echt.tres0r").path
    _without_links(monkeypatch, "link", "symlink")
    result = container.extract(out, tmp_path / "z", PASSWORD, only=["P/h", "P/s"])  # holt P/a dazu
    assert snapshot(tmp_path / "z") == {"P": None, "P/a": b"inhalt", "P/h": b"inhalt", "P/s": b"inhalt"}
    assert len(result.warnings) == 2
    with open(out, "rb") as stream:
        container.extract_stream(stream, tmp_path / "pipe", PASSWORD, only=["P/a", "P/h"])
    assert (tmp_path / "pipe" / "P" / "h").read_text() == "inhalt"


@posix_only
def test_only_with_signer_brings_the_hardlink_target(tmp_path):
    """Fund (Zufallstest): 'unpack --only P/h' holte das Ziel des Hardlinks dazu, mit --signer
    brach derselbe Aufruf ab ("nicht mit ausgewählt")."""
    from tres0r import keys

    src = tmp_path / "P"
    src.mkdir()
    (src / "a").write_text("inhalt")
    os.link(src / "a", src / "h")
    (src / "z").write_text("anderes")
    key = keys.generate_signing_key()
    out = pack([src], tmp_path / "c.tres0r", sign_with=key).path
    result = container.extract(out, tmp_path / "z", PASSWORD, only=["P/h"], signers=[key.public_key()])
    assert snapshot(tmp_path / "z") == {"P": None, "P/a": b"inhalt", "P/h": b"inhalt"}
    assert result.signer and result.entries == 2


def test_only_from_stream_names_missing_hardlink_target(tmp_path):
    """Fund: 'cat c.tres0r | tres0r unpack - --only P/h' (bzw. ein v1-Container) meldete
    'Archiv im Container ist defekt: seeking backwards is not allowed'."""
    old = tmp_path / "alt.tres0r"  # v1: kein Inhaltsverzeichnis -> Entpacken im Datenstrom
    write_raw_container(old, make_tar(LINKED[:2]))
    with pytest.raises(Tres0rError, match="Hardlink auf 'P/a', das nicht mit ausgewählt ist") as caught:
        container.extract(old, tmp_path / "z", PASSWORD, only=["P/h"])
    assert not isinstance(caught.value, FormatError)  # Bedienung, kein Schaden
    container.extract(old, tmp_path / "z", PASSWORD, only=["P/h", "P/a"])
    assert (tmp_path / "z" / "P" / "h").read_bytes() == b"inhalt"


# --- Passwort ändern --------------------------------------------------------
def test_change_password(packed, tmp_path):
    payload_before = packed.read_bytes()[container.inspect(packed).header_len:]
    container.change_password(packed, PASSWORD, "ganz-neues-passwort")
    assert packed.read_bytes()[container.inspect(packed).header_len:] == payload_before  # nicht neu verschlüsselt
    with pytest.raises(WrongPassword):
        container.list_contents(packed, PASSWORD)
    container.extract(packed, tmp_path / "neu", "ganz-neues-passwort")
    assert leftovers(tmp_path) == []


def test_change_password_wrong_old(packed, tmp_path):
    before = packed.read_bytes()
    with pytest.raises(WrongPassword):
        container.change_password(packed, "falsch", "egal")
    assert packed.read_bytes() == before
    assert leftovers(tmp_path) == []


def test_change_level(tmp_path, monkeypatch):
    # Dummy-KDF, deren Ergebnis von den Parametern abhängt – so bleibt der Test
    # schnell und prüft trotzdem, dass der Keyslot mit den neuen Parametern entsteht.
    monkeypatch.setattr("tres0r.header2.derive_key", lambda pw, salt, p: bytes([p.iterations]) * 32)
    src = tmp_path / "x.txt"
    src.write_text("x")
    out = tmp_path / "x.tres0r"
    container.create([src], out, PASSWORD, LEVELS["normal"])
    container.change_password(out, PASSWORD, "neu", LEVELS["schnell"])
    assert container.inspect(out).level == "schnell"
    container.extract(out, tmp_path / "z", "neu")
    assert (tmp_path / "z" / "x.txt").read_text() == "x"


# --- Ändern an Ort und Stelle: Symlinks, Rechte -------------------------------------
@posix_only
def test_changes_reach_the_file_behind_a_symlink(tmp_path):
    """Fund: 'passwd link.tres0r' ersetzte nur den Link durch eine geänderte Kopie – die echte
    Datei ließ sich weiter mit dem alten Passwort öffnen, gemeldet wurde "Passwort geändert"."""
    (tmp_path / "x").write_text("x")
    (tmp_path / "echt").mkdir()
    real = pack([tmp_path / "x"], tmp_path / "echt" / "c.tres0r").path
    link = tmp_path / "link.tres0r"
    link.symlink_to(real)
    container.change_password(link, PASSWORD, "neues-passwort")
    with pytest.raises(WrongPassword):
        container.verify(real, PASSWORD)
    container.add_keys(link, "neues-passwort", password="zweites-passwort", params=FAST)
    container.remove_key(link, "zweites-passwort", 0)
    with pytest.raises(WrongPassword):
        container.verify(real, "neues-passwort")
    assert link.is_symlink() and os.listdir(tmp_path / "echt") == ["c.tres0r"]
    container.verify(link, "zweites-passwort")


@posix_only
def test_protect_reaches_the_key_behind_a_symlink(tmp_path):
    """Fund: 'protect' ließ den ungeschützten Schlüssel hinter dem Symlink liegen."""
    from tres0r import keys

    real, link = tmp_path / "id.2024", tmp_path / "id.key"  # Name wie ein Containerteil
    keys.write_identity_file(real, keys.generate_identity())
    link.symlink_to(real)
    keys.protect_identity_file(link, "passphrase", FAST)
    assert link.is_symlink() and keys.is_protected(real) and real.stat().st_mode & 0o777 == 0o600


@posix_only
@pytest.mark.parametrize("split", [None, 1 << 20])
def test_changes_keep_the_mode(tmp_path, split):
    """Fund: Nach 'passwd' oder 'keys add-recipient' hatte ein gemeinsam genutzter Container
    0600 – niemand sonst konnte ihn noch lesen."""
    (tmp_path / "x").write_bytes(os.urandom(1_500_000))
    out = pack([tmp_path / "x"], tmp_path / "c.tres0r", split=split).path
    files = sorted(tmp_path.glob("c.tres0r*"))
    assert all(f.stat().st_mode & 0o777 == 0o600 for f in files)  # neu: weiterhin nur für den Besitzer
    for f in files:
        f.chmod(0o640)
    container.change_password(out, PASSWORD, "neues-passwort")
    assert [f.stat().st_mode & 0o777 for f in sorted(tmp_path.glob("c.tres0r*"))] == [0o640] * len(files)
    container.verify(out, "neues-passwort")


@posix_only
def test_changes_keep_the_owner(tmp_path, monkeypatch):
    """'sudo tres0r passwd' machte root zum Besitzer. Rechte einer Gruppe bekommt keine andere."""
    out = tmp_path / "c.tres0r"
    out.write_bytes(b"x")
    out.chmod(0o600)
    st = out.stat()
    wanted = os.stat_result((0o100660, *st[1:4], 4242, 4343, *st[6:10]))
    calls = []
    monkeypatch.setattr(os, "chown", lambda path, uid, gid: calls.append((uid, gid)))
    container._adopt_owner_and_mode(out, wanted)
    assert calls == [(4242, -1), (-1, 4343)]
    assert out.stat().st_mode & 0o777 == 0o600  # Gruppe ließ sich (hier) nicht übernehmen


def test_diff_ignores_the_container_itself(tmp_path):
    """Fund: Liegt der Container im gepackten Ordner, meldete jeder Vergleich ihn als "neu"."""
    root = tmp_path / "P"
    root.mkdir()
    (root / "a").write_bytes(os.urandom(1_500_000))
    for name, split in (("ganz.tres0r", None), ("teile.tres0r", 1 << 20)):
        out = pack([root], root / name, split=split).path
        assert container.diff(out, [root], PASSWORD).identical, name
        for file in root.glob(name + "*"):
            file.unlink()
    out = pack([root], root / "c.tres0r").path
    (root / "neu").write_text("n")
    assert [(c.name, c.status) for c in container.diff(out, [root], PASSWORD).changes] == [("P/neu", "neu")]


def test_lists_saved_with_a_byte_order_mark(tmp_path):
    """Fund: Windows-Editoren stellen ein BOM voran – das erste Muster einer .tres0rignore griff
    still nicht, die Datei landete doch im Container; Schlüssellisten wurden abgelehnt."""
    from tres0r import keys

    root = tmp_path / "P"
    root.mkdir()
    (root / "geheim.txt").write_text("g")
    (root / ".tres0rignore").write_text("\ufeffgeheim.txt\r\n", encoding="utf-8")
    assert [arc for _, arc, _ in container.scan([root]).entries] == ["P", "P/.tres0rignore"]
    identity = keys.generate_identity()
    for text, load in ((keys.public_text(identity), keys.load_recipients),
                       (keys.encode_identity(identity), keys.load_identities)):
        file = tmp_path / "liste.txt"
        file.write_text("\ufeff" + text + "\n", encoding="utf-8")
        assert len(load(file)) == 1


# --- Symlinks, die nirgends hinführen ----------------------------------------------
@posix_only
def test_dead_end_links_do_not_spoil_the_backup(tmp_path):
    """Fund (Zufallstest): Zeigte ein Symlink auf eine Symlink-Schleife oder "durch" eine Datei,
    ließ sich der ganze Container nicht mehr entpacken – gepackt wurde er ohne Hinweis."""
    root = tmp_path / "P"
    (root / "unter").mkdir(parents=True)
    (root / "datei").write_text("inhalt")
    links = {"a": "b", "b": "a", "c": "a", "selbst": "selbst", "z": "selbst", "durch": "datei/x",
             "unter/d": "../a", "unter/e": "../datei/../../P/x/"}
    for name, target in links.items():
        (root / name).symlink_to(target)
    out = pack([root], tmp_path / "c.tres0r").path
    container.append(out, [root], PASSWORD)
    for label, action in (("z", container.extract), ("s", container.salvage)):
        action(out, tmp_path / label, PASSWORD)
        folder = tmp_path / label / "P"
        assert (folder / "datei").read_text() == "inhalt"
        # gleiches Ziel; ob tarfile es vereinfacht ("x/../y" -> "y"), hängt von der Python-Version ab
        assert ({n: os.path.normpath(os.readlink(folder / n)) for n in links}
                == {n: os.path.normpath(t) for n, t in links.items()})


@posix_only
@pytest.mark.parametrize("target", ["a/../../draussen", "../a/../..", "datei/../../../etc/passwd"])
def test_dead_end_links_must_not_lead_outside(tmp_path, raw_writer, target):
    """Die eigene Prüfung für solche Links ist so streng wie data_filter."""
    bad = tmp_path / "boese.tres0r"
    raw_writer(bad, make_tar([_link("a", "b"), _link("b", "a"), _file("datei"), _link("link", target)]))
    assert_extract_fails(bad, tmp_path / "ziel", UnsafeArchive)
