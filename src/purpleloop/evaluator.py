"""evaluator.py : evalue une regle Sigma avec Chainsaw, fichier par fichier.

Un fichier est "detecte" s'il produit au moins une alerte. Les echantillons ne
sont designes que par leur identifiant neutre. Le jeu de TEST est bloque sauf
si --allow-test est donne : la boucle de correction ne doit jamais le voir.

Usage :
    purpleloop eval --rule rules/ref_T1003.yml --scope dev
    purpleloop eval --rule rules/x.yml --scope test --allow-test --negatives
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import loader, technique

DEFAULT_MAPPING = loader.ROOT / "tools" / "chainsaw" / "mappings" / "sigma-event-logs-all.yml"
ROLE_NEGATIF = "autre_technique"
SUMMARY_RE = re.compile(r"(\d+) Detections found")


def hunt_json(chainsaw: Path, evtx: Path, rule: Path, mapping: Path,
              timeout: int = 300, runner=subprocess.run) -> list:
    """Alertes (liste JSON de Chainsaw) de 'rule' sur 'evtx'. Leve RuntimeError en cas d'erreur.

    Le code de sortie est verifie, et le nombre d'alertes du JSON doit etre
    coherent avec la ligne de resume de Chainsaw quand elle est presente.
    """
    proc = runner(
        [str(chainsaw), "--no-banner", "hunt", str(evtx), "-s", str(rule),
         "--mapping", str(mapping), "--json"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Chainsaw code {proc.returncode} sur {evtx.name} : {proc.stderr.strip()[-300:]}"
        )
    items = loader.parse_search_output(proc.stdout)
    n = len(items)
    m = SUMMARY_RE.search(proc.stdout + "\n" + proc.stderr)
    if m is not None and int(m.group(1)) != n:
        raise RuntimeError(
            f"Incoherence sur {evtx.name} : JSON={n} alerte(s), resume Chainsaw={m.group(1)}"
        )
    return items


def run_hunt(chainsaw: Path, evtx: Path, rule: Path, mapping: Path,
             timeout: int = 300, runner=subprocess.run) -> int:
    """Nombre d'alertes de 'rule' sur 'evtx'."""
    return len(hunt_json(chainsaw, evtx, rule, mapping, timeout=timeout, runner=runner))


def evaluate(rule: Path, ids, chainsaw: Path, mapping: Path, runner=subprocess.run) -> dict:
    results = {}
    for sid in ids:
        evtx = loader.NEUTRAL_DIR / f"{sid}.evtx"
        try:
            if not evtx.exists():
                raise FileNotFoundError(f"Copie neutre absente : {evtx.name}")
            results[sid] = {"alertes": run_hunt(chainsaw, evtx, rule, mapping, runner=runner)}
        except (RuntimeError, FileNotFoundError, subprocess.TimeoutExpired) as exc:
            results[sid] = {"erreur": str(exc)}
    return results


def summarize(results: dict) -> dict:
    ok = {k: v for k, v in results.items() if "alertes" in v}
    return {
        "fichiers": len(results),
        "fichiers_avec_alerte": sum(1 for v in ok.values() if v["alertes"] > 0),
        "alertes_total": sum(v["alertes"] for v in ok.values()),
        "erreurs": len(results) - len(ok),
    }


def select_ids(scope: str, split: dict, allow_test: bool) -> list:
    if scope == "test" and not allow_test:
        raise PermissionError(
            "Le jeu de test est bloque : ajouter --allow-test pour l'evaluation finale"
        )
    return list(split[scope]["echantillons"])


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rule", required=True)
    p.add_argument("--scope", choices=["dev", "test"], default="dev")
    p.add_argument("--allow-test", action="store_true")
    p.add_argument("--negatives", action="store_true",
                   help="evalue aussi les fichiers d'autres techniques (controle de faux positifs)")
    p.add_argument("--benign", action="store_true",
                   help="evalue aussi le corpus benin du meme jeu (dev ou test)")
    p.add_argument("--chainsaw", default=None)
    p.add_argument("--mapping", default=str(DEFAULT_MAPPING))
    p.add_argument("--out", default=None)
    technique.add_argument(p)
    args = p.parse_args(argv)

    tech = technique.load(args.technique)
    rule = Path(args.rule)
    split = json.loads(tech.split_file.read_text(encoding="utf-8"))
    ids = select_ids(args.scope, split, args.allow_test)
    chainsaw, mapping = loader.find_chainsaw(args.chainsaw), Path(args.mapping)

    pos = evaluate(rule, ids, chainsaw, mapping)
    report = {
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "technique": tech.id, "regle": loader.relative_to_root(rule), "regle_sha256": sha256_of(rule), "scope": args.scope,
        "positifs": {"resultats": pos, "resume": summarize(pos)},
    }
    for sid, r in pos.items():
        print(f"{sid} : {r.get('alertes', 'ERREUR ' + r.get('erreur', ''))}")
    s = report["positifs"]["resume"]
    print(f"positifs {args.scope} : {s['fichiers_avec_alerte']}/{s['fichiers']} fichiers detectes, "
          f"{s['alertes_total']} alertes, {s['erreurs']} erreur(s)")

    n_err = s["erreurs"]
    if args.negatives:
        neg_ids = [x.id for x in loader.load_manifest(tech.manifest) if x.role == ROLE_NEGATIF]
        neg = evaluate(rule, neg_ids, chainsaw, mapping)
        report["negatifs"] = {"resultats": neg, "resume": summarize(neg)}
        ns = report["negatifs"]["resume"]
        flagged = sorted(k for k, v in neg.items() if v.get("alertes", 0) > 0)
        print(f"negatifs : {ns['fichiers_avec_alerte']}/{ns['fichiers']} fichiers avec alerte "
              f"{flagged}, {ns['erreurs']} erreur(s)")
        n_err += ns["erreurs"]

    if args.benign:
        from . import benign  # import tardif : benign depend de evaluator

        files = benign.load_benign(args.scope)
        ben = benign.evaluate_benign(rule, files, chainsaw, mapping, tech=tech)
        report["benin"] = ben
        if "erreur" in ben:
            print(f"benin {args.scope} : ERREUR {ben['erreur']}")
            n_err += 1
        else:
            print(f"benin {args.scope} : {ben['alertes']} alertes sur {ben['evenements']} evenements "
                  f"({ben['pour_10000_evenements']} pour 10000 evenements ; "
                  f"{ben['pour_100_acces']} pour 100 {tech.unite_courte} sur {ben['acces_lsass']}) "
                  f"masques en alerte : {ben['masques_en_alerte']}")

    out = Path(args.out) if args.out else loader.ROOT / "reports" / f"eval_{rule.stem}_{args.scope}.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Ecrit : {out}")
    return 1 if n_err else 0


if __name__ == "__main__":
    sys.exit(main())
