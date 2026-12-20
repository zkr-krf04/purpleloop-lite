import json

from purpleloop import results as mr


def _ev(det, tot, per100, alertes):
    return {"positifs": {"resume": {"fichiers_avec_alerte": det, "fichiers": tot}},
            "benin": {"alertes": alertes, "pour_100_acces": per100}}


def test_tableau_et_agregat(tmp_path):
    rep = tmp_path
    (rep / "runs").mkdir()
    (rep / "regles_test_declarees.txt").write_text("seul_x_r1_i1\nboucle_y_r1_i2\n")
    run = {"essais": [[{"rule_file": "rules/generated/seul_x_r1_i1.yml", "pos_detected": 6, "pos_total": 6, "ben_per_100": 15.9}],
                      [{"rule_file": "rules/generated/boucle_y_r1_i2.yml", "pos_detected": 6, "pos_total": 6, "ben_per_100": 0.0}]]}
    (rep / "runs" / "a.json").write_text(json.dumps(run))
    (rep / "eval_seul_x_r1_i1_test.json").write_text(json.dumps(_ev(3, 4, 13.8, 649)))
    (rep / "eval_boucle_y_r1_i2_test.json").write_text(json.dumps(_ev(3, 4, 0.0, 0)))
    for n in ("ref_original", "ref_adaptee"):
        (rep / f"{n}_test.json").write_text(json.dumps(_ev(0, 4, 0.0, 0)))
        (rep / f"{n}_benin_dev.json").write_text(json.dumps(_ev(0, 6, 0.0, 0)))
    rows = mr.build(rep)
    assert [r["regle"] for r in rows][:2] == ["seul_x_r1_i1", "boucle_y_r1_i2"]
    assert rows[0]["utilisable_test"] is False and rows[1]["utilisable_test"] is True
    assert rows[0]["dev_detectes"] == "6/6"
    agg = {a["mode"]: a for a in mr.aggregate(rows)}
    assert agg["seul"]["utilisables_test"] == 0 and agg["boucle"]["utilisables_test"] == 1
    assert "| seul_x_r1_i1 | seul | 6/6 |" in mr.to_markdown(rows, list(agg.values()))


def test_ordre_des_colonnes_fixe():
    rows = [{"utilisable_test": True, "test_detectes": "3/4", "mode": "seul", "regle": "a", "autre": 1},
            {"dev_detectes": "6/6", "regle": "b", "mode": "boucle"}]
    assert mr.columns(rows) == ["regle", "mode", "dev_detectes", "test_detectes", "utilisable_test", "autre"]
    assert mr.columns(list(reversed(rows))) == mr.columns(rows)
