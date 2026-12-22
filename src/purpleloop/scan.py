"""Balayage d'une technique, puis qualification des fichiers d'attaque (verite terrain).

Deux niveaux a ne pas confondre :
  presence   le fichier contient au moins un evenement cible (ex. un lancement de PowerShell) ;
  confirme   la documentation du scenario attribue l'usage de la technique a l'attaque.
Seuls les fichiers confirmes deviennent des positifs. La presence seule n'est jamais une verite terrain.

  purpleloop data scan --technique T1059.001      mesure la presence et prepare la grille
  purpleloop data qualify --technique T1059.001   controle la grille remplie et la faisabilite

Le balayage n'ecrit que des comptes, des identifiants neutres et, pour les attaques publiques, la
machine et le jour. Aucune ligne de commande n'est affichee ni ecrite ; rien n'est envoye a une API.
"""
from __future__ import annotations

import csv
import json
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from . import benign, loader, technique
from .technique import basename

STATUTS = ("confirme", "non_confirme", "indetermine")
COLUMNS = ["Id", "Tactique", "Original", "Lancements", "CommandesDistinctes", "ParentsDistincts", "MachineJour",
           "Statut", "Scenario", "Source", "Justification"]

# Criteres de FAISABILITE (pas de qualite scientifique), fixes le 22 decembre 2026 avant le balayage.
MIN_CONFIRMES = 8
MIN_SCENARIOS = 5
MAX_PART_SCENARIO = 0.5


def normalize(command: str) -> str:
    """Forme generale d'une commande : casse, espaces et chiffres neutralises."""
    return re.sub(r"\d+", "#", " ".join(str(command).lower().split()))


def profile(events, tech: technique.Technique) -> dict:
    """Comptes de diversite des evenements cibles d'un fichier."""
    commands, parents, sessions, days, n = set(), set(), set(), set(), 0
    for ev in events:
        event = ev.get("Event", {})
        data = event.get("EventData", {}) or {}
        if not tech.is_target(data):
            continue
        n += 1
        commands.add(normalize(data.get("CommandLine", "")))
        parents.add(basename(data.get("ParentImage", "")))
        day = str(data.get("UtcTime", ""))[:10]
        days.add(day)
        sessions.add(f"{event.get('System', {}).get('Computer', '?')} {day}")
    return {"lancements": n, "commandes": commands, "parents": parents, "sessions": sessions, "jours": days}


def scan_files(samples, chainsaw, tech: technique.Technique, search=None) -> tuple:
    """id -> profil ; id -> message d'erreur."""
    search = search or (lambda path: loader.run_search(chainsaw, path, tech.search_expr, timeout=900))
    profiles, errors = {}, {}
    for s in samples:
        try:
            profiles[s.id] = profile(search(loader.NEUTRAL_DIR / f"{s.id}.evtx"), tech)
        except Exception as exc:  # noqa: BLE001 - un fichier illisible ne doit pas arreter le balayage
            errors[s.id] = str(exc)[:160]
    return profiles, errors


def summarize(samples, profiles: dict) -> dict:
    present = {sid: p for sid, p in profiles.items() if p["lancements"]}
    tactic = {s.id: s.tactique for s in samples}

    def distinct(key):
        return len(set().union(*(p[key] for p in present.values()))) if present else 0

    return {"fichiers_balayes": len(profiles), "fichiers_presence": len(present),
            "evenements_cibles": sum(p["lancements"] for p in present.values()),
            "commandes_distinctes": distinct("commandes"), "parents_distincts": distinct("parents"),
            "machines_jours_distincts": distinct("sessions"),
            "par_tactique": dict(sorted(Counter(tactic[sid] for sid in present).items())),
            "fichiers": {sid: present[sid]["lancements"] for sid in sorted(present)}}


def write_grid(samples, profiles: dict, path: Path) -> bool:
    """Grille de qualification a remplir a la main. Ne remplace jamais une grille existante."""
    if path.exists():
        return False
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        w.writeheader()
        for s in samples:
            p = profiles.get(s.id)
            if p and p["lancements"]:
                w.writerow({"Id": s.id, "Tactique": s.tactique, "Original": s.original,
                            "Lancements": p["lancements"], "CommandesDistinctes": len(p["commandes"]),
                            "ParentsDistincts": len(p["parents"]), "MachineJour": " ; ".join(sorted(p["sessions"]))})
    return True


def read_grid(path: Path) -> list:
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return [{k: (v or "").strip() for k, v in row.items() if k} for row in csv.DictReader(fh)]


def assess(rows: list) -> dict:
    """Controle de la grille et criteres de faisabilite."""
    problems = []
    for r in rows:
        if r["Statut"] not in STATUTS:
            problems.append(f"{r['Id']} : Statut vide ou inconnu (attendu : {', '.join(STATUTS)})")
        elif not r["Justification"]:
            problems.append(f"{r['Id']} : Justification manquante")
        elif r["Statut"] == "confirme" and not (r["Scenario"] and r["Source"]):
            problems.append(f"{r['Id']} : un fichier confirme exige Scenario et Source")
    scenarios = Counter(r["Scenario"] for r in rows if r["Statut"] == "confirme")
    n = sum(scenarios.values())
    share = max(scenarios.values()) / n if n else 0.0
    criteria = {f"au moins {MIN_CONFIRMES} fichiers confirmes": n >= MIN_CONFIRMES,
                f"au moins {MIN_SCENARIOS} scenarios distincts": len(scenarios) >= MIN_SCENARIOS,
                f"aucun scenario au-dela de {MAX_PART_SCENARIO:.0%} des fichiers": 0 < share <= MAX_PART_SCENARIO}
    return {"problemes": problems, "confirmes": n, "scenarios": dict(scenarios.most_common()), "criteres": criteria,
            "statuts": dict(Counter(r["Statut"] or "a_qualifier" for r in rows)),
            "faisable": not problems and all(criteria.values())}


def grid_path(tech: technique.Technique) -> Path:
    return loader.ROOT / "reports" / f"qualification_{tech.slug}.csv"


def cmd_scan(args) -> int:
    tech = technique.load(args.technique)
    samples = loader.load_manifest(loader.MANIFEST)  # tous les fichiers d'attaque, quel que soit le role
    chainsaw = loader.find_chainsaw(args.chainsaw)
    profiles, errors = scan_files(samples, chainsaw, tech)
    report = {"technique": tech.id, "date": datetime.now(UTC).isoformat(timespec="seconds"),
              "evenement": tech.search_expr, "cible": f"{tech.champ_cible} finit par {list(tech.cible_finit_par)}",
              "attaques": summarize(samples, profiles), "erreurs": errors}
    if not args.no_benign:
        report["benin_dev"] = {}
        for bf in benign.load_benign("dev"):
            benign.verify(bf)
            p = profile(loader.run_search(chainsaw, bf.path, tech.search_expr, timeout=900), tech)
            report["benin_dev"][bf.id] = {
                "evenements": bf.evenements, "cibles": p["lancements"], "commandes_distinctes": len(p["commandes"]),
                "parents_distincts": len(p["parents"]), "jours": len(p["jours"])}
    out = loader.ROOT / "reports" / f"scan_{tech.slug}.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    a = report["attaques"]
    print(f"{tech.id} : PRESENCE dans {a['fichiers_presence']} fichiers sur {a['fichiers_balayes']} "
          "(ce ne sont pas encore des positifs)")
    print(f"  {tech.libelle_evenements} : {a['evenements_cibles']} ; commandes distinctes : {a['commandes_distinctes']} ; "
          f"parents distincts : {a['parents_distincts']} ; couples machine/jour : {a['machines_jours_distincts']}")
    for tact, n in a["par_tactique"].items():
        print(f"  {tact:24} {n}")
    for bid, b in report.get("benin_dev", {}).items():
        print(f"benin {bid} : {b['cibles']} {tech.libelle_evenements} sur {b['evenements']} evenements ; commandes "
              f"distinctes : {b['commandes_distinctes']} ; parents distincts : {b['parents_distincts']} ; jours : {b['jours']}")
    grid = grid_path(tech)
    created = write_grid(samples, profiles, grid)
    print(f"grille de qualification {'creee' if created else 'deja presente, conservee'} : {loader.relative_to_root(grid)}")
    print(f"erreurs : {len(errors)}   detail : {loader.relative_to_root(out)}")
    return 1 if errors else 0


def cmd_qualify(args) -> int:
    grid = grid_path(technique.load(args.technique))
    if not grid.exists():
        print(f"Grille absente : {loader.relative_to_root(grid)} (lancer d'abord 'purpleloop data scan')")
        return 1
    r = assess(read_grid(grid))
    print(f"statuts : {r['statuts']}")
    print(f"confirmes : {r['confirmes']} ; scenarios : {r['scenarios']}")
    for name, ok in r["criteres"].items():
        print(f"  [{'x' if ok else ' '}] {name}")
    for p in r["problemes"]:
        print(f"  a completer : {p}")
    print("FAISABLE (condition minimale, pas une garantie de qualite)" if r["faisable"] else "NON FAISABLE en l'etat")
    return 0 if r["faisable"] else 1
