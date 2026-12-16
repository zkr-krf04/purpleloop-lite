"""Comparaison « seul » / « boucle » a budget de requetes egal (aucun appel API, aucune evaluation).

Question : la boucle fait-elle mieux que simplement tirer k regles « seul » et garder la meilleure
(selection sur le DEV, avec le meme critere que la boucle), k etant le nombre moyen de requetes
d'un essai de boucle ?

Lit : deux rapports de reports/runs/ (un « seul », un « boucle ») et, si presents,
reports/eval_<regle>_test.json (resultats test deja produits).
Ecrit : results/comparaison_budget.md

Usage : python scripts/budget_matched.py [--seul REPORT] [--boucle REPORT]
"""
from __future__ import annotations

import argparse
import itertools
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import experiment as ex  # noqa: E402

FP_MAX = 1.0
DEFAULT_SEUL = "seul_20261209_111906.json"
DEFAULT_BOUCLE = "boucle_20261209_114644.json"


def load_runs(path: Path) -> list:
    data = json.loads(path.read_text(encoding="utf-8"))
    return [[ex.Attempt(**a) for a in run] for run in data["essais"] if run]


def test_result(reports: Path, attempt: ex.Attempt):
    """(fichiers detectes, total, alertes benines pour 100 acces) au test, ou None."""
    if not attempt.rule_file:
        return None
    f = reports / f"eval_{Path(attempt.rule_file).stem}_test.json"
    if not f.exists():
        return None
    d = json.loads(f.read_text(encoding="utf-8"))
    s = d["positifs"]["resume"]
    return s["fichiers_avec_alerte"], s["fichiers"], d.get("benin", {}).get("pour_100_acces")


def summarize(label: str, picks: list, reports: Path) -> dict:
    n = len(picks)
    tests = [t for t in (test_result(reports, a) for a in picks) if t]
    out = {
        "methode": label, "choix": n,
        "dev_succes": sum(1 for a in picks if ex.is_success(a)),
        "dev_detectes_moyenne": round(statistics.mean(a.pos_detected or 0 for a in picks), 2),
        "dev_sous_seuil": sum(1 for a in picks if a.valid and a.ben_ok is True),
    }
    if len(tests) == n:
        out["test_detectes_moyenne"] = round(statistics.mean(t[0] for t in tests), 2)
        out["test_sous_seuil"] = sum(1 for t in tests if t[2] is not None and t[2] <= FP_MAX)
    return out


def compare(seul_runs: list, boucle_runs: list, reports: Path) -> tuple:
    total_requests = sum(len(r) for r in boucle_runs)
    k = max(1, round(total_requests / len(boucle_runs)))
    pool = [run[0] for run in seul_runs]
    k_eff = min(k, len(pool))
    subsets = list(itertools.combinations(pool, k_eff))
    rows = [
        summarize("seul, 1 tirage (1 requete)", pool, reports),
        summarize(f"seul, meilleur de {k_eff} tirages ({k_eff} requetes)",
                  [ex.best_of(list(s)) for s in subsets], reports),
        summarize(f"boucle (en moyenne {total_requests / len(boucle_runs):.1f} requetes)",
                  [ex.best_of(r) for r in boucle_runs], reports),
    ]
    return rows, k_eff, len(subsets)


def to_markdown(rows: list, k: int, n_sub: int) -> str:
    L = ["# Comparaison a budget de requetes egal (genere par scripts/budget_matched.py)", "",
         f"Meilleur de {k} : toutes les combinaisons de {k} essais « seul » parmi les essais disponibles "
         f"({n_sub} combinaisons), choix par le critere du DEV (utilisable, sous le seuil, detection). "
         "Les combinaisons ne sont pas independantes : a lire comme un ordre de grandeur, pas comme une "
         "probabilite.", "",
         "| Methode | Choix | Dev : succes complets | Dev : detectes (moy.) | Dev : sous le seuil | "
         "Test : detectes (moy.) | Test : sous le seuil |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append("| {methode} | {choix} | {dev_succes} | {dev_detectes_moyenne} | {dev_sous_seuil} | {td} | {ts} |"
                 .format(td=r.get("test_detectes_moyenne", "-"), ts=r.get("test_sous_seuil", "-"), **r))
    L += ["", "Petit echantillon (5 essais par mode) : constats, pas de test statistique.", ""]
    return "\n".join(L)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    runs_dir = ROOT / "reports" / "runs"
    p.add_argument("--seul", default=str(runs_dir / DEFAULT_SEUL))
    p.add_argument("--boucle", default=str(runs_dir / DEFAULT_BOUCLE))
    p.add_argument("--out", default=str(ROOT / "results" / "comparaison_budget.md"))
    args = p.parse_args(argv)
    rows, k, n_sub = compare(load_runs(Path(args.seul)), load_runs(Path(args.boucle)), ROOT / "reports")
    md = to_markdown(rows, k, n_sub)
    out = Path(args.out)
    out.parent.mkdir(exist_ok=True)
    out.write_text(md, encoding="utf-8")
    print(md)
    print(f"Ecrit : {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
