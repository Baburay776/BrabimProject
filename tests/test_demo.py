import demo
from hiretrue.errors import HireTrueError


def reject(code):
    raise HireTrueError(code, "example")


def test_demo_blocks_everything(capsys):
    assert demo.main() == 0
    assert "8 of 8 attacks blocked" in capsys.readouterr().out


def test_demo_reports_failures(monkeypatch, capsys):
    assert demo.attack_blocked("x", "BAD_CHAIN", lambda: reject("BAD_CHAIN"))
    assert not demo.attack_blocked("x", "BAD_CHAIN", lambda: None)
    assert not demo.attack_blocked("x", "BAD_CHAIN", lambda: reject("WRONG_ROLE"))
    # Break one real defence: the whole demo must then exit with an error.
    monkeypatch.setattr(demo, "unseal", lambda envelope, key: b"opened")
    assert demo.main() == 1
    assert "NOT BLOCKED" in capsys.readouterr().out
