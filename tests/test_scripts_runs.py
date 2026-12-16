import json
import sys
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "src"))
import budget_matched as bm  # noqa: E402
import replay_run as rr  # noqa: E402

import experiment as ex  # noqa: E402


def att(run, it, det, ben_ok, per100, yaml="a: 1", **kw):
    return ex.Attempt(run=run, iteration=it, valid=True, pos_detected=det, pos_total=6, neg_flagged=0,
                      ben_alertes=0 if ben_ok else 700, ben_per_100=per100, ben_ok=ben_ok,
                      yaml=yaml, rule_file=f"rules/generated/x_r{run}_i{it}.yml", **kw)


def reports(tmp_path):
    seul = {"mode": "seul", "essais": [[asdict(att(1, 1, 6, False, 16.0))],
                                       [asdict(att(2, 1, 4, True, 0.0))],
                                       [asdict(att(3, 1, 4, True, 0.0))]]}
    boucle = {"mode": "boucle", "essais": [[asdict(att(1, 1, 4, True, 0.0, yaml="a: 1\nb: 2")),
                                            asdict(att(1, 2, 6, True, 0.0, yaml="a: 1\nb: 3"))]]}
    for n, d in (("s.json", seul), ("b.json", boucle)):
        (tmp_path / n).write_text(json.dumps(d))
    return tmp_path / "s.json", tmp_path / "b.json"


def test_budget_egal(tmp_path):
    s, b = reports(tmp_path)
    rows, k, n_sub = bm.compare(bm.load_runs(s), bm.load_runs(b), tmp_path)
    assert k == 2 and n_sub == 3
    assert rows[0]["dev_succes"] == 0 and rows[0]["choix"] == 3
    assert rows[1]["dev_sous_seuil"] == 3          # toute paire contient une regle propre
    assert rows[2]["dev_succes"] == 1 and rows[2]["dev_detectes_moyenne"] == 6
    assert "test_detectes_moyenne" not in rows[2]  # pas de rapport test dans ce dossier
    assert "| boucle" in bm.to_markdown(rows, k, n_sub)


def test_rejeu_montre_les_changements(tmp_path):
    _, b = reports(tmp_path)
    txt = rr.replay(json.loads(b.read_text()), 1)
    assert "Iteration 1" in txt and "Iteration 2" in txt
    assert "-b: 2" in txt and "+b: 3" in txt
    assert "SUCCES" in txt
