"""Rejoue une execution enregistree (reports/runs/*.json) : aucun appel API, aucune donnee requise.

Pour un essai, affiche chaque iteration : resultat mesure, motifs de rejet, fichiers rates,
alertes benines (comptes et masques seulement) et ce qui a change dans la regle d'une iteration
a la suivante.

Usage : python scripts/replay_run.py reports/runs/boucle_20261209_114644.json --run 1
"""
from __future__ import annotations

import argparse
import difflib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import experiment as ex  # noqa: E402


def describe(a: ex.Attempt) -> list:
    if not a.valid:
        return ["regle REFUSEE par le validateur : " + " ; ".join(a.errors)]
    if a.chainsaw_error:
        return [f"Chainsaw n'a pas pu utiliser la regle : {a.chainsaw_error}"]
    lines = [f"attaques dev : {a.pos_detected}/{a.pos_total} detectees"
             + (f" ; ratees : {', '.join(a.missed)}" if a.missed else "")]
    if a.neg_flagged is not None:
        lines.append(f"autres techniques : {a.neg_flagged}/{a.neg_total} avec alerte")
    if a.ben_alertes is not None:
        masks = ", ".join(f"{k} ({v})" for k, v in a.ben_masks.items()) or "aucun"
        lines.append(f"benin dev : {a.ben_alertes} alertes ({a.ben_per_100} pour 100 acces), masques : {masks}")
    if ex.is_success(a):
        lines.append("=> SUCCES : tout detecte, sous le seuil de faux positifs")
    return lines


def diff(prev: str, cur: str) -> list:
    d = difflib.unified_diff(prev.splitlines(), cur.splitlines(), "avant", "apres", lineterm="", n=1)
    return [x for x in d if not x.startswith(("---", "+++", "@@"))]


def replay(report: dict, run: int) -> str:
    essais = [r for r in report["essais"] if r]
    if not 1 <= run <= len(essais):
        raise SystemExit(f"essai {run} absent (1 a {len(essais)})")
    attempts = [ex.Attempt(**a) for a in essais[run - 1]]
    out = [f"{report['mode']} - essai {run} - modele {report.get('modele', '?')} - "
           f"{len(attempts)} iteration(s)", ""]
    prev = ""
    for a in attempts:
        out.append(f"### Iteration {a.iteration}")
        out += [f"- {x}" for x in describe(a)]
        if a.yaml:
            changes = diff(prev, a.yaml) if prev else []
            if changes:
                out += ["", "Changements de la regle :", "```diff"] + changes + ["```"]
            elif not prev:
                out += ["", "Regle proposee :", "```yaml", a.yaml, "```"]
            prev = a.yaml
        out.append("")
    return "\n".join(out)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("report")
    p.add_argument("--run", type=int, default=1)
    args = p.parse_args(argv)
    report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    print(replay(report, args.run))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
