import pytest

from purpleloop import cli


def test_aide_liste_les_commandes(capsys):
    assert cli.main([]) == 0
    out = capsys.readouterr().out
    for name in cli.COMMANDS:
        assert name in out


def test_commande_inconnue():
    assert cli.main(["inexistante"]) == 2


def test_chaque_commande_pointe_vers_un_main():
    import importlib
    for module, _ in cli.COMMANDS.values():
        assert callable(importlib.import_module(f"purpleloop.{module}").main)


def test_delegation(monkeypatch):
    from purpleloop import replay
    seen = {}
    monkeypatch.setattr(replay, "main", lambda argv: seen.setdefault("argv", argv) and 0)
    assert cli.main(["replay", "x.json", "--run", "2"]) == 0
    assert seen["argv"] == ["x.json", "--run", "2"]


def test_version(capsys):
    assert cli.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == cli.__version__
    with pytest.raises(SystemExit):
        cli.main(["replay", "--help"])
