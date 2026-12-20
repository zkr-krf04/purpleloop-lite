"""Chemin complet de `purpleloop eval` (sans Chainsaw ni donnees) : protege les imports tardifs."""
import dataclasses
import json

from purpleloop import benign, evaluator, loader, technique


def test_main_avec_benin(tmp_path, monkeypatch, capsys):
    split = tmp_path / "split.json"
    split.write_text(json.dumps({"dev": ["X1", "X2"], "test": ["X3"]}), encoding="utf-8")
    rule = tmp_path / "r.yml"
    rule.write_text("title: r\n", encoding="utf-8")
    tech = dataclasses.replace(technique.load(), split_file=split)
    monkeypatch.setattr(technique, "load", lambda technique_id=technique.DEFAULT_ID: tech)
    monkeypatch.setattr(loader, "find_chainsaw", lambda explicit=None: tmp_path / "chainsaw")
    monkeypatch.setattr(evaluator, "select_ids", lambda scope, s, allow: s[scope])
    monkeypatch.setattr(evaluator, "evaluate", lambda r, ids, c, m: {i: {"alertes": 1} for i in ids})
    monkeypatch.setattr(benign, "load_benign", lambda scope: ["fichier"])
    monkeypatch.setattr(benign, "evaluate_benign", lambda r, f, c, m, tech=None: {
        "alertes": 0, "evenements": 10, "pour_10000_evenements": 0.0, "pour_100_acces": 0.0,
        "acces_lsass": 5, "masques_en_alerte": {}})
    out = tmp_path / "rapport.json"
    assert evaluator.main(["--rule", str(rule), "--scope", "dev", "--benign", "--out", str(out)]) == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["positifs"]["resume"]["fichiers_avec_alerte"] == 2
    assert report["benin"]["alertes"] == 0
    assert "benin dev : 0 alertes" in capsys.readouterr().out
