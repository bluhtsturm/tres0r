import importlib
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from tres0r import cli, keys
from tres0r.cli import main
from tres0r.errors import Cancelled
from tres0r.kdf import LEVELS

from conftest import FAST, PASSWORD

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def fast_levels(monkeypatch):
    for name in LEVELS:
        monkeypatch.setitem(LEVELS, name, FAST)


@pytest.fixture
def pwfile(tmp_path):
    f = tmp_path / "pw.txt"
    f.write_text(PASSWORD + "\n", encoding="utf-8")
    return str(f)


@pytest.fixture
def identity(tmp_path, capsys):
    path = tmp_path / "ich.key"
    assert main(["keygen", "-o", str(path), "--unprotected"]) == 0
    public = capsys.readouterr().out.strip()
    assert public.startswith("tres0r-pub-")
    return str(path), public


def run_json(capsys, argv):
    capsys.readouterr()  # Ausgaben vorheriger Befehle verwerfen
    code = main([*argv, "--json"])
    captured = capsys.readouterr()
    return code, json.loads(captured.out)


def _has_zstd():
    for module in ("compression.zstd", "zstandard"):
        try:
            importlib.import_module(module)
            return True
        except ImportError:
            pass
    return False


# --- Schlüssel --------------------------------------------------------------
def test_keygen_and_pubkey(identity, capsys):
    path, public = identity
    code, data = run_json(capsys, ["pubkey", path])
    assert code == 0 and data["public_keys"] == [public]
    assert main(["keygen", "-o", path, "--unprotected"]) == 1  # nie überschreiben
    assert "nicht überschrieben" in capsys.readouterr().err


def test_recipient_only_roundtrip(tmp_path, sample_tree, identity, capsys):
    key_path, public = identity
    out = tmp_path / "r.tres0r"
    assert main(["pack", str(sample_tree[1]), "-o", str(out), "-r", public, "--no-password"]) == 0
    code, data = run_json(capsys, ["info", str(out)])
    assert data["format_version"] == 2 and [s["type"] for s in data["slots"]] == ["empfaenger"]
    assert data["kdf"] is None
    code, data = run_json(capsys, ["unpack", str(out), "-o", str(tmp_path / "z"), "-i", key_path])
    assert code == 0 and data["names"] == ["einzeln.txt"]


def test_no_password_needs_other_key(tmp_path, sample_tree, capsys):
    assert main(["pack", str(sample_tree[1]), "-o", str(tmp_path / "x.tres0r"), "--no-password"]) == 1
    assert "mindestens einen Empfänger" in capsys.readouterr().err


def test_recovery_phrase_opens_container(tmp_path, sample_tree, pwfile, capsys):
    out = tmp_path / "rec.tres0r"
    code, data = run_json(capsys, ["pack", str(sample_tree[1]), "-o", str(out), "--password-file", pwfile,
                                   "--offline", "--recovery", "--wordlist", "en"])
    assert code == 0 and data["slots"][0].startswith("Passwort") and data["slots"][1] == "Wiederherstellung"
    phrase_file = tmp_path / "phrase"
    phrase_file.write_text(data["recovery"].replace("-", " ") + "\n")
    code, data = run_json(capsys, ["verify", str(out), "--password-file", str(phrase_file)])
    assert code == 0 and data["checked_hashes"]


def test_keys_management(tmp_path, sample_tree, pwfile, identity, capsys):
    key_path, public = identity
    out = tmp_path / "k.tres0r"
    main(["pack", str(sample_tree[1]), "-o", str(out), "--password-file", pwfile, "--offline"])
    second = tmp_path / "zweites"
    second.write_text("ein-zweites-langes-passwort\n")
    base = [str(out), "--password-file", pwfile]
    assert main(["keys", "add-password", *base, "--new-password-file", str(second), "--offline"]) == 0
    assert main(["keys", "add-recipient", *base, "-r", public]) == 0
    code, data = run_json(capsys, ["keys", "add-recovery", *base])
    assert code == 0 and data["added"] == [3] and len(data["recovery"].split("-")) == 20
    code, data = run_json(capsys, ["keys", "list", str(out)])
    assert data["command"] == "keys list"
    assert [s["type"] for s in data["slots"]] == ["passwort", "passwort", "empfaenger", "wiederherstellung"]

    code, data = run_json(capsys, ["keys", "remove", str(out), "0", "-i", key_path])
    assert code == 0 and data["removed"] == {"index": 0, "type": "passwort"}
    assert main(["verify", str(out), "--password-file", pwfile]) == 2
    assert main(["verify", str(out), "--password-file", str(second)]) == 0


def test_passwd_v2(tmp_path, sample_tree, pwfile, capsys):
    out = tmp_path / "p.tres0r"
    main(["pack", str(sample_tree[1]), "-o", str(out), "--password-file", pwfile, "--offline"])
    new = tmp_path / "neu"
    new.write_text("brandneues-langes-passwort\n")
    code, data = run_json(capsys, ["passwd", str(out), "--password-file", pwfile, "--new-password-file", str(new),
                                   "--offline", "-l", "stark"])
    assert code == 0 and data["level"] == "stark"
    assert main(["verify", str(out), "--password-file", str(new)]) == 0


@pytest.mark.skipif(not _has_zstd(), reason="kein zstd")
def test_pack_compressed_and_only(tmp_path, sample_tree, pwfile, capsys):
    out = tmp_path / "z.tres0r"
    assert main(["pack", *map(str, sample_tree), "-o", str(out), "-z", "--password-file", pwfile, "--offline"]) == 0
    code, data = run_json(capsys, ["info", str(out)])
    assert data["compression"] == "zstd" and data["has_index"]
    code, data = run_json(capsys, ["unpack", str(out), "-o", str(tmp_path / "t"), "--password-file", pwfile,
                                   "--only", "Projekt/Unterordner/tief"])
    assert code == 0 and (tmp_path / "t/Projekt/Unterordner/tief/x.dat").exists()
    assert not (tmp_path / "t/Projekt/notiz.txt").exists()


# --- Datenströme ------------------------------------------------------------
def test_encrypt_decrypt_files(tmp_path, identity, capsys):
    key_path, public = identity
    src = tmp_path / "daten.bin"
    src.write_bytes(os.urandom(250_000))
    sealed, back = tmp_path / "daten.tres0r", tmp_path / "zurueck.bin"
    assert main(["encrypt", str(src), "-o", str(sealed), "-r", public, "--no-password"]) == 0
    code, data = run_json(capsys, ["info", str(sealed)])
    assert data["payload_type"] == "roh" and not data["has_index"]
    assert main(["decrypt", str(sealed), "-o", str(back), "-i", key_path]) == 0
    assert back.read_bytes() == src.read_bytes()
    assert main(["decrypt", str(sealed), "-o", str(back), "-i", key_path]) == 1  # existiert schon
    assert main(["list", str(sealed), "-i", key_path]) == 1  # Rohdaten haben keine Liste


def test_json_and_stdout_exclude_each_other(tmp_path, capsys):
    code, data = run_json(capsys, ["encrypt", "-o", "-", "--no-password", "-r",
                                   keys.encode_recipient(keys.generate_identity().public_key())])
    assert code == 1 and "stdout" in data["error"]["message"]


def _run(args, stdin=None, cwd=None):
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    return subprocess.run([sys.executable, "-m", "tres0r", *args], input=stdin, capture_output=True,
                          cwd=cwd, env=env, timeout=120)


def test_real_pipes(tmp_path, identity):
    key_path, public = identity
    data = os.urandom(400_000)
    sealed = _run(["encrypt", "-o", "-", "-r", public, "--no-password", "-l", "schnell"], stdin=data)
    assert sealed.returncode == 0, sealed.stderr.decode()
    plain = _run(["decrypt", "-", "-i", key_path], stdin=sealed.stdout)
    assert plain.returncode == 0 and plain.stdout == data

    broken = _run(["decrypt", "-", "-i", key_path], stdin=sealed.stdout[:-500])
    assert broken.returncode == 3  # Abschneiden fällt auf – Exit-Code prüfen!


def test_secrets_not_read_from_stdin_that_carries_data(tmp_path, pwfile):
    """Fund: 'encrypt - --password-file -' las das Passwort gepuffert von stdin – die
    folgenden ~8 KiB der Daten fehlten im Container, trotzdem Exit 0."""
    data = os.urandom(300_000)
    out = tmp_path / "c.tres0r"
    sealed = _run(["encrypt", "-", "-o", str(out), "--password-file", "-", "--offline"],
                  stdin=PASSWORD.encode() + b"\n" + data)
    assert sealed.returncode == 1 and not out.exists()
    assert "--password-file bitte als Datei" in sealed.stderr.decode()

    ok =_run(["encrypt", "-", "-o", str(out), "--password-file", pwfile, "--offline", "-l", "schnell"], stdin=data)
    assert ok.returncode == 0, ok.stderr.decode()
    container_bytes = out.read_bytes()
    for argv in (["decrypt", "-", "-o", "-", "--password-file", "-"],
                 ["decrypt", "-", "-o", "-", "--password-file", pwfile, "--key-passphrase-file", "-"],
                 ["unpack", "-", "-o", str(tmp_path / "ziel"), "--key-passphrase-file", "-"]):
        refused = _run(argv, stdin=PASSWORD.encode() + b"\n" + container_bytes)
        assert refused.returncode == 1 and "stdin liefert schon den Container" in refused.stderr.decode(), argv
    plain = _run(["decrypt", "-", "-o", "-", "--password-file", pwfile], stdin=container_bytes)
    assert plain.returncode == 0 and plain.stdout == data


def test_decrypt_tar_container_to_tar(tmp_path, sample_tree, pwfile):
    out = tmp_path / "t.tres0r"
    main(["pack", *map(str, sample_tree), "-o", str(out), "--password-file", pwfile, "--offline"])
    tar_path = tmp_path / "archiv.tar"
    assert main(["decrypt", str(out), "-o", str(tar_path), "--password-file", pwfile]) == 0
    with tarfile.open(tar_path) as tar:
        assert "Projekt/notiz.txt" in tar.getnames()


# --- Bestätigung der Wiederherstellungsphrase -------------------------------
def test_confirm_recovery(monkeypatch, capsys):
    phrase = "-".join(f"wort{i}" for i in range(1, 21))
    monkeypatch.setattr(cli, "_ask", lambda prompt: "")

    class FixedRandom:
        def sample(self, population, k):
            return [2, 9, 16][:k]

    monkeypatch.setattr(cli._random, "SystemRandom", FixedRandom)
    answers = iter(["wort3", "falsch", "wort17", "wort3", "wort10", "WORT17"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(answers))
    cli._confirm_recovery(phrase)
    err = capsys.readouterr().err
    assert "Bestätigt" in err and "noch 2 Versuch" in err and " 1 wort1" in err

    answers = iter(["x"] * 9)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(answers))
    with pytest.raises(Cancelled):
        cli._confirm_recovery(phrase)


# --- Anteile gibt es nur einmal --------------------------------------------------
def _shares_pack(tmp_path, name, *extra):
    return main(["pack", str(tmp_path / "x"), "-o", str(tmp_path / name), "--no-password", "--shares", "2/3",
                 "--shares-dir", str(tmp_path / "anteile"), *extra])


def test_existing_share_files_are_noticed_before_packing(tmp_path, capsys, pwfile):
    """Fund: Lagen im Ordner schon Anteile, wurde der Container trotzdem angelegt und erst das
    Speichern scheiterte – ohne Passwort war er damit für immer verschlossen (und mit --force
    der alte Container überschrieben)."""
    (tmp_path / "x").write_text("x")
    assert _shares_pack(tmp_path, "a.tres0r") == 0
    before = (tmp_path / "a.tres0r").read_bytes()
    capsys.readouterr()
    assert _shares_pack(tmp_path, "a.tres0r", "--force") == 1 and _shares_pack(tmp_path, "b.tres0r") == 1
    assert "existiert bereits" in capsys.readouterr().err
    assert (tmp_path / "a.tres0r").read_bytes() == before and not (tmp_path / "b.tres0r").exists()
    assert main(["encrypt", str(tmp_path / "x"), "-o", str(tmp_path / "c.tres0r"), "--no-password", "--shares", "2/3",
                 "--shares-dir", str(tmp_path / "anteile")]) == 1 and not (tmp_path / "c.tres0r").exists()
    assert main(["pack", str(tmp_path / "x"), "-o", str(tmp_path / "d.tres0r"), "--password-file", pwfile,
                 "--offline"]) == 0
    slots = (tmp_path / "d.tres0r").read_bytes()
    assert main(["keys", "add-shares", str(tmp_path / "d.tres0r"), "2/3", "--password-file", pwfile,
                 "--shares-dir", str(tmp_path / "anteile")]) == 1
    assert (tmp_path / "d.tres0r").read_bytes() == slots


def test_shares_are_shown_when_saving_fails(tmp_path, capsys, monkeypatch):
    """Scheitert das Speichern trotz Vorprüfung (Datenträger voll), stehen sie auf dem Bildschirm."""
    import re

    (tmp_path / "x").write_text("x")

    def full(path, data):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(keys, "_write_new", full)
    assert _shares_pack(tmp_path, "a.tres0r") == 1
    err = capsys.readouterr().err
    shares = re.findall(r"tres0r-teil-\S+", err)
    assert len(shares) == 3 and "bitte jetzt notieren" in err
    assert main(["verify", str(tmp_path / "a.tres0r"), "--share", shares[0], "--share", shares[2]]) == 0


# --- Namen aus fremden Containern ------------------------------------------------
@pytest.mark.skipif(os.name != "posix", reason="solche Namen gibt es unter Windows nicht")
def test_control_characters_in_names_are_shown_not_sent(tmp_path, capsys, pwfile):
    """Fund: Dateinamen gingen ungefiltert ans Terminal – ein fremder Container konnte den
    Bildschirm löschen, den Fenstertitel ändern oder Meldungen vortäuschen."""
    root = tmp_path / "P"
    root.mkdir()
    names = ["\x1b[2J\x1b]0;titel\x07", "a\nSignatur gültig: tres0r-sig-x", "c1\x9b31m", "Ümläut 日本 ✓"]
    for name in names:
        (root / name).write_text("x")
    out, pw = str(tmp_path / "c.tres0r"), ["--password-file", pwfile]
    texts = []
    for argv in (["pack", str(root), "-o", out, "--offline", *pw], ["list", out, *pw],
                 ["unpack", out, "-o", str(tmp_path / "z"), *pw], ["diff", out, str(root / "c1\x9b31m"), *pw],
                 ["unpack", out, "-o", str(tmp_path / "z"), *pw]):
        main(argv)
        captured = capsys.readouterr()
        texts.append(captured.out + captured.err)
    everything = "".join(texts)
    assert not set(everything) & {"\x1b", "\x07", "\x9b"} and "\nSignatur gültig: tres0r-sig-x" not in everything
    assert "P/\\x1b[2J\\x1b]0;titel\\x07" in texts[1] and "Ümläut 日本 ✓" in texts[1]


@pytest.mark.skipif(sys.platform != "linux", reason="Namen ohne gültiges UTF-8")
def test_json_keeps_names_without_valid_utf8(tmp_path, pwfile):
    """Fund: In --json stand "?" statt des Bytes – der Eintrag war daraus nicht mehr zu benennen."""
    root = tmp_path / "P"
    root.mkdir()
    name = os.fsdecode(b"caf\xe9")
    (root / name).write_text("x")
    out = str(tmp_path / "c.tres0r")
    assert _run(["pack", str(root), "-o", out, "--password-file", pwfile, "--offline", "-l", "schnell"]).returncode == 0
    listed = _run(["list", out, "--password-file", pwfile, "--json"])
    assert f"P/{name}" in [e["name"] for e in json.loads(listed.stdout)["entries"]]
