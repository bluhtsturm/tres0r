"""T18–T23. Sichtbare Ergebnisse der API, der CLI und beider Oberflächen."""
import asyncio
import json
import os

import pytest

from conftest import FAST, PASSWORD
from tres0r import LEVELS, cli, container as c
from tres0r.mount import ContainerFS


@pytest.fixture
def pwfile(tmp_path):
    file = tmp_path / "pw"
    file.write_text(PASSWORD, encoding="utf-8")
    return str(file)


@pytest.mark.skipif(os.name != "posix", reason="POSIX")
def test_t18_mount_link_size_is_byte_length(tmp_path):
    root = tmp_path / "P"
    root.mkdir()
    (root / "Grüße").touch()
    (root / "Link").symlink_to("Grüße")
    out = c.create([root], tmp_path / "set", PASSWORD, FAST).path
    fs = ContainerFS(out, PASSWORD)
    try:
        assert fs.readlink("/P/Link") == "Grüße"
        assert fs.attributes("/P/Link")["st_size"] == os.lstat(root / "Link").st_size
    finally:
        fs.close()


def test_t19_json_error_on_bad_option(capsys):
    try:
        code = cli.main(["pack", "Foto", "--json", "--falsche-option"])
    except SystemExit as exc:
        code = exc.code
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out, "Kein JSON auf stdout"
    payload = json.loads(captured.out)
    assert payload["ok"] is False and payload["exit_code"] == code and payload["error"]


def test_t20_split_stdout_is_rejected_before_output(tmp_path, pwfile, capsysbinary, monkeypatch):
    for name in LEVELS:
        monkeypatch.setitem(LEVELS, name, FAST)
    src = tmp_path / "daten"
    src.write_bytes(b"x" * (2 << 20))
    try:
        code = cli.main(["encrypt", str(src), "-o", "-", "--split", "1M",
                         "--password-file", pwfile, "--offline"])
    except SystemExit as exc:
        code = exc.code
    size = len(capsysbinary.readouterr().out)
    assert (code, size) == (1, 0)


@pytest.fixture
def hidden_archive(tmp_path):
    src = tmp_path / "Daten"
    src.touch()
    return c.create([src], tmp_path / ".tres0r", PASSWORD, FAST).path


@pytest.fixture
def qt():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    return widgets.QApplication.instance() or widgets.QApplication([])


def test_t21_gui_diff_accepts_suffix_only(qt, hidden_archive, monkeypatch):
    from tres0r import gui
    window = gui.MainWindow(hidden_archive.parent)
    asked = []
    monkeypatch.setattr(window, "choose_source", lambda title, start=None: asked.append(start))
    try:
        window.select(hidden_archive)
        window.diff()
        assert asked
    finally:
        window.close()
        qt.processEvents()


def test_t21_tui_diff_accepts_suffix_only(hidden_archive):
    pytest.importorskip("textual")
    from tres0r import tui

    async def run():
        app = tui.Tres0rApp(hidden_archive.parent)
        async with app.run_test(size=(120, 40)) as pilot:
            app.select(hidden_archive)
            app.main.action_diff()
            await pilot.pause()
            assert isinstance(app.screen, tui.PathScreen)
    asyncio.run(run())


@pytest.fixture
def skipped_source(tmp_path, monkeypatch):
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO benötigt POSIX")
    for name in LEVELS:
        monkeypatch.setitem(LEVELS, name, FAST)
    source = tmp_path / "Projekt"
    source.mkdir()
    (source / "normal").touch()
    os.mkfifo(source / "Statuskanal")
    return source


def test_t22_gui_pack_explains_skipped_input(qt, skipped_source, monkeypatch):
    from tres0r import gui
    window = gui.MainWindow(skipped_source.parent)
    visible = []

    def accept(dialog):
        dialog.passwords.password.setText(PASSWORD)
        dialog.passwords.confirm.setText(PASSWORD)
        return True

    def execute(title, job, success=None, summary=None):
        result = job(None)
        assert any(p.endswith("Statuskanal") for p in result.skipped)
        visible.append(summary(result))
        return result

    monkeypatch.setattr(window, "run_dialog", accept)
    monkeypatch.setattr(window, "acceptable_password", lambda *_: True)
    monkeypatch.setattr(window, "run_task", execute)
    monkeypatch.setattr(window, "show_info", visible.append)
    try:
        window.pack([skipped_source])
        assert "Statuskanal" in " ".join(visible)
    finally:
        window.close()
        qt.processEvents()


def test_t22_tui_pack_explains_skipped_input(skipped_source, monkeypatch):
    pytest.importorskip("textual")
    from textual.widgets import Input
    from tres0r import tui

    async def run():
        app = tui.Tres0rApp(skipped_source.parent)
        monkeypatch.setattr(app, "vet_password", lambda *a, **kw: kw["proceed"]())
        async with app.run_test(size=(120, 40)) as pilot:
            app.select(skipped_source)
            app.main.action_pack()
            await pilot.pause()
            for field in ("#password", "#confirm"):
                app.screen.query_one(field, Input).value = PASSWORD
            app.screen._start()
            for _ in range(200):
                await pilot.pause(0.05)
                if isinstance(app.screen, tui.ProgressScreen) and app.screen.is_finished:
                    break
            assert isinstance(app.screen, tui.ProgressScreen) and app.screen.is_finished
            assert any(p.endswith("Statuskanal") for p in app.screen.outcome.skipped)
            assert "Statuskanal" in str(app.screen.query_one("#outcome").render())
    asyncio.run(run())


@pytest.mark.skipif(os.name != "posix", reason="POSIX")
def test_t23_salvage_does_not_count_absent_link(tmp_path, monkeypatch, capsys, pwfile):
    folder = tmp_path / "P"
    (folder / "Fotos").mkdir(parents=True)
    (folder / "Verweis").symlink_to("Fotos", target_is_directory=True)
    out = c.create([folder], tmp_path / "set", PASSWORD, FAST).path

    def unsupported(*args, **kwargs):
        raise OSError("Zielmedium ohne Link-Unterstützung")

    monkeypatch.setattr(os, "symlink", unsupported)
    dest = tmp_path / "Ziel"
    code = cli.main(["salvage", str(out), "-o", str(dest), "--password-file", pwfile, "--json"])
    data = json.loads(capsys.readouterr().out)
    assert (dest / "P/Fotos").is_dir()
    if not os.path.lexists(dest / "P/Verweis"):
        assert (code, data["complete"], "P/Verweis" in data["recovered"]) == (3, False, False)
