"""Gemeinsame Helfer von TUI und GUI: Werte von außen dürfen nie eine Oberfläche beenden."""
import os

import pytest

from tres0r import frontend, passgen, pwgen
from tres0r.errors import HibpUnavailable, Tres0rError


def test_user_path(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert frontend.user_path("  ~/x.tres0r ") == tmp_path / "x.tres0r"
    with pytest.raises(Tres0rError, match="Pfad angeben"):
        frontend.user_path("  ")


@pytest.mark.skipif(os.name != "posix", reason="Windows rät einen Ordner")
def test_unknown_home_is_an_ordinary_error():
    with pytest.raises(Tres0rError, match="~gibtsnicht'"):
        frontend.user_path("~gibtsnicht/ziel")


@pytest.mark.parametrize("mtime", [1, 1_700_000_000, -1, -(10**11), 300_000_000_000, 10**18, 10**40, -(10**40)])
def test_timestamp_never_fails(mtime):
    assert frontend.timestamp(mtime)


def test_timestamp_falls_back_to_utc(monkeypatch):
    class Windows(frontend.datetime):  # dort scheitert fromtimestamp an allem vor 1970
        @classmethod
        def fromtimestamp(cls, value, tz=None):
            raise OSError(22, "Invalid argument")
    monkeypatch.setattr(frontend, "datetime", Windows)
    assert frontend.timestamp(-86400) == "1969-12-31 00:00 UTC"


def test_describe_path(tmp_path):
    (tmp_path / "a").write_text("abc")
    assert frontend.describe_path(tmp_path) == ("Ordner", None)
    assert frontend.describe_path(tmp_path / "a") == ("Datei", 3)
    assert frontend.describe_path(tmp_path / "weg") == ("nicht mehr vorhanden", None)
    if os.name == "posix":
        (tmp_path / "kaputt").symlink_to("weg")
        assert frontend.describe_path(tmp_path / "kaputt") == ("Symlink ohne Ziel", None)


def test_broken_hibp_answers_are_unavailable(monkeypatch):
    """Fund: Eine mittendrin abgebrochene Antwort (HTTPException, kein OSError) kam als
    unerwarteter Fehler an statt als "nicht erreichbar"."""
    import http.client

    def broken(password):
        raise http.client.IncompleteRead(b"abc")
    monkeypatch.setattr(pwgen, "check_password_pwned", broken)
    with pytest.raises(HibpUnavailable, match="nicht erreichbar"):
        passgen.hibp_count("x")
    monkeypatch.undo()
    with pytest.raises(HibpUnavailable, match="UTF-8"):  # scheitert vor jeder Anfrage
        passgen.hibp_count("caf\udce9")
