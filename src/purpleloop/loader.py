"""loader.py : manifeste, separation dev/test par groupe, inventaire des champs.

Les echantillons ne sont designes que par leur identifiant neutre (X001...),
jamais par leur nom d'origine : certains noms declenchent l'antivirus quand ils
apparaissent dans une ligne de commande.

Usage (depuis la racine du projet, venv active) :
    purpleloop data split
    purpleloop data inventory
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import re
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

# Racine du depot (src/purpleloop/loader.py -> ../..). PURPLELOOP_ROOT permet de la changer.
ROOT = Path(os.environ.get("PURPLELOOP_ROOT", Path(__file__).resolve().parents[2])).resolve()
MANIFEST = ROOT / "reports" / "manifest_all.csv"
NEUTRAL_DIR = ROOT / "data" / "neutral_all"
SPLIT_FILE = ROOT / "reports" / "split_T1003_001.json"
INVENTORY_FILE = ROOT / "reports" / "inventaire_champs_dev.json"

ROLE_POSITIF = "positif_T1003_001"
DEFAULT_SEED = 42
PINNED_DEV = ("G1",)  # groupe deja inspecte a la main : il ne peut pas etre en test
N_DEV_EXTRA = 2       # groupes supplementaires tires au sort pour le dev
SEARCH_EXPR = "Event.System.EventID: =10"


@dataclass(frozen=True)
class Sample:
    id: str
    tactique: str
    original: str
    sha256: str
    detections: int
    eid10_lsass: int
    groupe: str
    role: str


@dataclass(frozen=True)
class Split:
    seed: int
    seed_used: int
    dev_groups: tuple
    test_groups: tuple


# --------------------------------------------------------------------------
# Manifeste
# --------------------------------------------------------------------------
def _to_int(value: str, column: str, sample_id: str) -> int:
    try:
        return int(value)
    except ValueError:
        raise ValueError(
            f"Manifeste : valeur '{value}' invalide dans '{column}' pour {sample_id} "
            "(un resultat en erreur doit etre relance avant d'aller plus loin)"
        ) from None


def load_manifest(path: Path = MANIFEST) -> list:
    """Lit le manifeste. utf-8-sig : PowerShell 5.1 ecrit un BOM."""
    samples = []
    with open(path, encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            sid = row["Id"]
            samples.append(
                Sample(
                    id=sid,
                    tactique=row["Tactique"],
                    original=row["Original"],
                    sha256=row["Sha256"],
                    detections=_to_int(row["Detections"], "Detections", sid),
                    eid10_lsass=_to_int(row["Eid10Lsass"], "Eid10Lsass", sid),
                    groupe=(row.get("Groupe") or "").strip(),
                    role=(row.get("Role") or "").strip(),
                )
            )
    return samples


def positives(samples) -> list:
    return [s for s in samples if s.role == ROLE_POSITIF]


def by_group(samples) -> dict:
    groups = defaultdict(list)
    for s in samples:
        if not s.groupe:
            raise ValueError(f"Positif sans groupe : {s.id}")
        groups[s.groupe].append(s)
    return dict(groups)


# --------------------------------------------------------------------------
# Separation dev / test par groupe
# --------------------------------------------------------------------------
def split_groups(
    samples,
    seed: int = DEFAULT_SEED,
    pinned_dev=PINNED_DEV,
    n_dev_extra: int = N_DEV_EXTRA,
    max_tries: int = 100,
) -> Split:
    """Un groupe (famille d'outil) n'est jamais des deux cotes.

    Regles fixees avant tout appel au LLM :
      - les groupes 'pinned_dev' sont en dev ;
      - n_dev_extra autres groupes sont tires au sort (graine fixe) pour le dev ;
      - le test doit contenir au moins un groupe que la regle de reference rate
        entierement ; sinon on essaie seed+1, seed+2... (suite deterministe).
    """
    groups = by_group(positives(samples))
    for g in pinned_dev:
        if g not in groups:
            raise ValueError(f"Groupe impose en dev introuvable : {g}")

    free = sorted(g for g in groups if g not in pinned_dev)
    if n_dev_extra >= len(free):
        raise ValueError("Pas assez de groupes pour remplir le dev et le test")

    miss = {g for g, ss in groups.items() if all(s.detections == 0 for s in ss)}
    if not (miss - set(pinned_dev)):
        raise ValueError("Contrainte impossible : aucun groupe rate hors groupes imposes")

    for k in range(max_tries):
        rng = random.Random(seed + k)
        dev_extra = sorted(rng.sample(free, n_dev_extra))
        test = sorted(set(free) - set(dev_extra))
        if miss & set(test):
            return Split(
                seed=seed,
                seed_used=seed + k,
                dev_groups=tuple(sorted(pinned_dev) + dev_extra),
                test_groups=tuple(test),
            )
    raise ValueError("Aucune separation valide trouvee")


def split_to_dict(samples, split: Split) -> dict:
    groups = by_group(positives(samples))

    def side(names):
        ids = sorted(s.id for g in names for s in groups[g])
        return {"groupes": list(names), "echantillons": ids}

    return {
        "technique": "T1003.001",
        "graine_demandee": split.seed,
        "graine_utilisee": split.seed_used,
        "dev": side(split.dev_groups),
        "test": side(split.test_groups),
    }


# --------------------------------------------------------------------------
# Chainsaw : recherche d'evenements et inventaire des champs
# --------------------------------------------------------------------------
def relative_to_root(path) -> str:
    """Chemin relatif au projet quand c'est possible : aucun chemin personnel dans les rapports."""
    p = Path(path).resolve()
    try:
        return p.relative_to(ROOT).as_posix()
    except ValueError:
        return p.name


def find_chainsaw(explicit=None) -> Path:
    if explicit:
        return Path(explicit)
    found = sorted((ROOT / "tools" / "chainsaw").glob("chainsaw*.exe"))
    if not found:
        raise FileNotFoundError("Chainsaw introuvable dans tools/chainsaw (voir --chainsaw)")
    return found[0]


def parse_search_output(text: str) -> list:
    """Extrait le tableau JSON de la sortie de 'chainsaw search --json'."""
    # Les lignes d'etat de Chainsaw commencent par "[+]" : on cherche un "[" suivi
    # d'un objet ou de "]" pour ne pas les confondre avec le debut du JSON.
    match = re.search(r"\[\s*[\{\]]", text)
    if match is None:
        return []
    data, _ = json.JSONDecoder().raw_decode(text[match.start():])
    if not isinstance(data, list):
        raise ValueError("Sortie Chainsaw inattendue : tableau JSON attendu")
    return data


def run_search(chainsaw: Path, evtx: Path, expr: str = SEARCH_EXPR, timeout: int = 300) -> list:
    # Liste d'arguments, pas de shell. Le code de sortie est verifie : une erreur
    # d'execution n'est jamais confondue avec "0 resultat".
    proc = subprocess.run(
        [str(chainsaw), "--no-banner", "search", "-t", expr, str(evtx), "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Chainsaw code {proc.returncode} sur {evtx.name} : {proc.stderr.strip()[-300:]}"
        )
    return parse_search_output(proc.stdout)


def lsass_access_events(events) -> list:
    out = []
    for ev in events:
        data = ev.get("Event", {}).get("EventData", {})
        if str(data.get("TargetImage", "")).lower().endswith("lsass.exe"):
            out.append(data)
    return out


def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower()


def build_inventory(events_by_sample: dict) -> dict:
    """Champs reellement presents, valeurs d'acces et modules de CallTrace."""
    fields, access, sources, modules = Counter(), Counter(), Counter(), Counter()
    n_events = 0
    for evs in events_by_sample.values():
        for data in evs:
            n_events += 1
            fields.update(data.keys())
            if "GrantedAccess" in data:
                access[str(data["GrantedAccess"]).lower()] += 1
            if "SourceImage" in data:
                sources[_basename(str(data["SourceImage"]))] += 1
            for frame in str(data.get("CallTrace", "")).split("|"):
                if frame:
                    modules[_basename(frame.rsplit("+", 1)[0])] += 1
    return {
        "evenements_lsass": n_events,
        "champs_presents": dict(sorted(fields.items())),
        "GrantedAccess": dict(access.most_common()),
        "SourceImage_noms": dict(sources.most_common()),
        "CallTrace_modules": dict(modules.most_common()),
    }


# --------------------------------------------------------------------------
# Ligne de commande
# --------------------------------------------------------------------------
def cmd_split(args) -> int:
    samples = load_manifest(Path(args.manifest))
    split = split_groups(samples, seed=args.seed)
    result = split_to_dict(samples, split)
    SPLIT_FILE.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Ecrit : {SPLIT_FILE}")
    print(f"dev  : groupes {result['dev']['groupes']} -> {len(result['dev']['echantillons'])} fichiers")
    print(f"test : groupes {result['test']['groupes']} -> {len(result['test']['echantillons'])} fichiers")
    print(f"graine utilisee : {split.seed_used}")
    return 0


def cmd_inventory(args) -> int:
    # Uniquement les echantillons DEV : le test ne doit jamais alimenter le prompt.
    split = json.loads(SPLIT_FILE.read_text(encoding="utf-8"))
    chainsaw = find_chainsaw(args.chainsaw)
    events = {}
    for sid in split["dev"]["echantillons"]:
        evtx = NEUTRAL_DIR / f"{sid}.evtx"
        if not evtx.exists():
            raise FileNotFoundError(f"Copie neutre absente : {evtx}")
        events[sid] = lsass_access_events(run_search(chainsaw, evtx))
    inv = build_inventory(events)
    INVENTORY_FILE.write_text(json.dumps(inv, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Ecrit : {INVENTORY_FILE}")
    print(f"{inv['evenements_lsass']} evenements d'acces LSASS dans le dev")
    print("champs :", ", ".join(inv["champs_presents"]))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("split", help="calcule la separation dev/test par groupe")
    s.add_argument("--manifest", default=str(MANIFEST))
    s.add_argument("--seed", type=int, default=DEFAULT_SEED)
    s.set_defaults(func=cmd_split)

    i = sub.add_parser("inventory", help="inventaire des champs sur le dev uniquement")
    i.add_argument("--chainsaw", default=None)
    i.set_defaults(func=cmd_inventory)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
