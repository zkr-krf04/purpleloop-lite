"""Genere results/resultats.md et results/resultats.csv a partir de reports/.

Lit uniquement des fichiers deja produits (aucun appel reseau, aucune evaluation) :
- reports/regles_test_declarees.txt : les 10 regles declarees avant l'ouverture du test
- reports/runs/*.json               : resultats dev des experiences (par tentative)
- reports/eval_<regle>_test.json    : resultats test
- reports/ref_*_dev.json / ref_*_test.json : regles de reference (reperes, non choisies)

Usage : purpleloop report
"""
from __future__ import annotations

import csv
import json
import statistics
from pathlib import Path

from .loader import ROOT

REPORTS = ROOT / "reports"
OUT = ROOT / "results"
FP_MAX = 1.0  # alertes benignes pour 100 acces LSASS (seuil fixe avant le test)


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def dev_from_runs(reports: Path) -> dict:
    """stem de regle -> chiffres dev (tentative correspondante)."""
    out = {}
    for f in sorted((reports / "runs").glob("*.json")):
        data = _load(f)
        for run in data.get("essais", []):
            for a in run:
                if a.get("rule_file"):
                    out[Path(a["rule_file"]).stem] = a
    return out


def row_from_eval(label: str, mode: str, ev_test: dict | None, dev: dict | None) -> dict:
    r = {"regle": label, "mode": mode}
    if dev is not None:
        r["dev_detectes"] = f"{dev['pos_detected']}/{dev['pos_total']}"
        r["dev_benin_pour_100"] = dev["ben_per_100"]
    if ev_test is not None:
        s = ev_test["positifs"]["resume"]
        r["test_detectes"] = f"{s['fichiers_avec_alerte']}/{s['fichiers']}"
        b = ev_test.get("benin", {})
        r["test_benin_alertes"] = b.get("alertes")
        r["test_benin_pour_100"] = b.get("pour_100_acces")
        r["utilisable_test"] = (b.get("pour_100_acces") is not None and b["pour_100_acces"] <= FP_MAX)
    return r


def ref_dev(path: Path):
    d = _load(path)
    if not d:
        return None
    s, b = d["positifs"]["resume"], d.get("benin", {})
    return {"pos_detected": s["fichiers_avec_alerte"], "pos_total": s["fichiers"],
            "ben_per_100": b.get("pour_100_acces")}


def build(reports: Path = REPORTS) -> list:
    declared = (reports / "regles_test_declarees.txt").read_text(encoding="utf-8").split()
    devs = dev_from_runs(reports)
    rows = []
    for stem in declared:
        mode = "boucle" if stem.startswith("boucle") else "seul"
        rows.append(row_from_eval(stem, mode, _load(reports / f"eval_{stem}_test.json"), devs.get(stem)))
    for label, dev_f, test_f in (("ref_originale", "ref_original_benin_dev.json", "ref_original_test.json"),
                                 ("ref_adaptee", "ref_adaptee_benin_dev.json", "ref_adaptee_test.json")):
        rows.append(row_from_eval(label, "reference", _load(reports / test_f), ref_dev(reports / dev_f)))
    return rows


def aggregate(rows: list) -> list:
    out = []
    for mode in ("seul", "boucle"):
        rs = [r for r in rows if r["mode"] == mode]
        if not rs:
            continue
        use = [r for r in rs if r.get("utilisable_test")]
        out.append({"mode": mode, "regles": len(rs), "utilisables_test": len(use),
                    "test_detectes_moyenne": round(statistics.mean(
                        int(r["test_detectes"].split("/")[0]) for r in rs), 2)})
    return out


def to_markdown(rows: list, agg: list) -> str:
    L = ["# Resultats T1003.001 (genere par purpleloop report)", "",
         f"Seuil de faux positifs : {FP_MAX} alerte pour 100 acces a LSASS (fixe avant le test).", "",
         "| Regle | Mode | Dev detectes | Dev benin /100 | Test detectes | Test benin (alertes) | Test benin /100 | Sous le seuil FP |",
         "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append("| {} | {} | {} | {} | {} | {} | {} | {} |".format(
            r["regle"], r["mode"], r.get("dev_detectes", "-"), r.get("dev_benin_pour_100", "-"),
            r.get("test_detectes", "-"), r.get("test_benin_alertes", "-"), r.get("test_benin_pour_100", "-"),
            "oui" if r.get("utilisable_test") else "non"))
    L += ["", "## Par mode", "", "| Mode | Regles | Sous le seuil FP au test | Detectes au test (moyenne) |", "|---|---|---|---|"]
    for a in agg:
        L.append(f"| {a['mode']} | {a['regles']} | {a['utilisables_test']} | {a['test_detectes_moyenne']} |")
    L += ["", "Petit echantillon (6 fichiers dev, 4 fichiers test, 5 essais par mode) : constats, pas de test statistique.", ""]
    return "\n".join(L)


COLUMNS = ["regle", "mode", "dev_detectes", "dev_benin_pour_100",
           "test_detectes", "test_benin_alertes", "test_benin_pour_100", "utilisable_test"]


def columns(rows: list) -> list:
    """Ordre fixe des colonnes : le CSV est identique d'une execution a l'autre."""
    present = {k for r in rows for k in r}
    return [c for c in COLUMNS if c in present] + sorted(present - set(COLUMNS))


def main(argv=None) -> int:
    rows = build()
    OUT.mkdir(exist_ok=True)
    keys = columns(rows)
    with open(OUT / "resultats.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    (OUT / "resultats.md").write_text(to_markdown(rows, aggregate(rows)), encoding="utf-8")
    print(f"Ecrit : {OUT / 'resultats.md'} et {OUT / 'resultats.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
