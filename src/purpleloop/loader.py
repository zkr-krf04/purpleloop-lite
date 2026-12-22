"""loader.py : manifeste, separation dev/test par groupe, inventaire des champs.

Les echantillons ne sont designes que par leur identifiant neutre (X001...),
jamais par leur nom d'origine : certains noms declenchent l'antivirus quand ils
apparaissent dans une ligne de commande.

Usage (depuis la racine du projet, venv active) :
    purpleloop data prepare     copies neutres depuis le depot source (voir prepare.py)
    purpleloop data check       verification des copies neutres
    purpleloop data scan        presence d'une technique par fichier, grille de qualification
    purpleloop data qualify     controle de la grille remplie (verite terrain)
    purpleloop data split       separation dev/test par groupe
    purpleloop data inventory   inventaire des champs du dev
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import re
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from . import technique as tq
from .paths import ROOT

NEUTRAL_DIR = ROOT / "data" / "neutral_all"
# Valeurs de la technique par defaut (T1003.001) ; les commandes acceptent --technique.
_DEFAULT = tq.load()
MANIFEST = _DEFAULT.manifest
SPLIT_FILE = _DEFAULT.split_file
INVENTORY_FILE = _DEFAULT.inventory_file
ROLE_POSITIF = _DEFAULT.role_positif
SEARCH_EXPR = _DEFAULT.search_expr

DEFAULT_SEED = 42
PINNED_DEV = _DEFAULT.groupes_dev_imposes  # groupes deja inspectes a la main : jamais en test
N_DEV_EXTRA = 2       # groupes supplementaires tires au sort pour le dev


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


def positives(samples, role: str = ROLE_POSITIF) -> list:
    return [s for s in samples if s.role == role]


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
    role: str = ROLE_POSITIF,
) -> Split:
    """Un groupe (famille d'outil) n'est jamais des deux cotes.

    Regles fixees avant tout appel au LLM :
      - les groupes 'pinned_dev' sont en dev ;
      - n_dev_extra autres groupes sont tires au sort (graine fixe) pour le dev ;
      - le test doit contenir au moins un groupe que la regle de reference rate
        entierement ; sinon on essaie seed+1, seed+2... (suite deterministe).
    """
    groups = by_group(positives(samples, role))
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


def split_to_dict(samples, split: Split, tech: tq.Technique = _DEFAULT) -> dict:
    groups = by_group(positives(samples, tech.role_positif))

    def side(names):
        ids = sorted(s.id for g in names for s in groups[g])
        return {"groupes": list(names), "echantillons": ids}

    return {
        "technique": tech.id,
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


def target_events(events, tech: tq.Technique = _DEFAULT) -> list:
    """EventData des evenements cibles de la technique."""
    return tech.target_events(events)


def lsass_access_events(events) -> list:
    """Evenements cibles de T1003.001 (acces a lsass.exe) : nom historique."""
    return target_events(events, tq.load("T1003.001"))


def total_events(inventory: dict) -> int:
    """Nombre d'evenements cibles d'un inventaire (cle historique de T1003.001 acceptee)."""
    return inventory.get("evenements_cibles", inventory.get("evenements_lsass", 0)) or 0


def build_inventory(events_by_sample: dict, tech: tq.Technique = _DEFAULT) -> dict:
    """Champs reellement presents, valeurs du champ cle et elements de contexte (dev uniquement)."""
    fields, key_values, context = Counter(), Counter(), Counter()
    names = {f: Counter() for f in tech.champs_noms}
    n_events = 0
    for evs in events_by_sample.values():
        for data in evs:
            n_events += 1
            fields.update(data.keys())
            if tech.champ_cle and tech.champ_cle in data:
                key_values[str(data[tech.champ_cle]).lower()] += 1
            for f, counter in names.items():
                if f in data:
                    counter[tq.basename(data[f])] += 1
            context.update(tech.context_items(data))
    inv = {"technique": tech.id, "evenements_cibles": n_events, "champs_presents": dict(sorted(fields.items()))}
    if tech.champ_cle:
        inv[tech.champ_cle] = dict(key_values.most_common())
    for f, counter in names.items():
        inv[f"{f}_noms"] = dict(counter.most_common())
    if tech.context_key:
        inv[tech.context_key] = dict(context.most_common())
    return inv


# --------------------------------------------------------------------------
# Ligne de commande
# --------------------------------------------------------------------------
def cmd_split(args) -> int:
    tech = tq.load(args.technique)
    samples = load_manifest(Path(args.manifest) if args.manifest else tech.manifest)
    split = split_groups(samples, seed=args.seed, pinned_dev=tech.groupes_dev_imposes, role=tech.role_positif)
    result = split_to_dict(samples, split, tech)
    tech.split_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Ecrit : {tech.split_file}")
    print(f"dev  : groupes {result['dev']['groupes']} -> {len(result['dev']['echantillons'])} fichiers")
    print(f"test : groupes {result['test']['groupes']} -> {len(result['test']['echantillons'])} fichiers")
    print(f"graine utilisee : {split.seed_used}")
    return 0


def cmd_inventory(args) -> int:
    # Uniquement les echantillons DEV : le test ne doit jamais alimenter le prompt.
    tech = tq.load(args.technique)
    split = json.loads(tech.split_file.read_text(encoding="utf-8"))
    chainsaw = find_chainsaw(args.chainsaw)
    events = {}
    for sid in split["dev"]["echantillons"]:
        evtx = NEUTRAL_DIR / f"{sid}.evtx"
        if not evtx.exists():
            raise FileNotFoundError(f"Copie neutre absente : {evtx}")
        events[sid] = target_events(run_search(chainsaw, evtx, tech.search_expr), tech)
    inv = build_inventory(events, tech)
    tech.inventory_file.write_text(json.dumps(inv, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Ecrit : {tech.inventory_file}")
    print(f"{inv['evenements_cibles']} {tech.libelle_evenements} dans le dev")
    print("champs :", ", ".join(inv["champs_presents"]))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("split", help="calcule la separation dev/test par groupe")
    s.add_argument("--manifest", default=None, help="defaut : le manifeste de la technique")
    tq.add_argument(s)
    s.add_argument("--seed", type=int, default=DEFAULT_SEED)
    s.set_defaults(func=cmd_split)

    i = sub.add_parser("inventory", help="inventaire des champs sur le dev uniquement")
    i.add_argument("--chainsaw", default=None)
    tq.add_argument(i)
    i.set_defaults(func=cmd_inventory)

    sc = sub.add_parser("scan", help="compte les evenements cibles d'une technique (attaques et benin dev)")
    tq.add_argument(sc)
    sc.add_argument("--chainsaw", default=None)
    sc.add_argument("--no-benign", action="store_true", help="ne pas compter le corpus benin")
    sc.set_defaults(func=_cmd_scan)

    q = sub.add_parser("qualify", help="controle la grille de qualification et la faisabilite")
    tq.add_argument(q)
    q.set_defaults(func=_cmd_qualify)

    for name, helptext in (("prepare", "recree les copies neutres depuis le depot source (empreintes verifiees)"),
                           ("check", "verifie les copies neutres existantes")):
        c = sub.add_parser(name, help=helptext)
        tq.add_argument(c)
        c.add_argument("--out", default=None, help="dossier des copies neutres (defaut : data/neutral_all)")
        if name == "prepare":
            c.add_argument("--source", default=None, help="clone d'EVTX-ATTACK-SAMPLES (defaut : data/EVTX-ATTACK-SAMPLES)")
            c.add_argument("--allow-other-commit", action="store_true")
        c.set_defaults(func=_cmd_prepare if name == "prepare" else _cmd_check)

    args = p.parse_args(argv)
    return args.func(args)


def _cmd_scan(args) -> int:
    from . import scan
    return scan.cmd_scan(args)


def _cmd_qualify(args) -> int:
    from . import scan
    return scan.cmd_qualify(args)


def _cmd_prepare(args) -> int:
    from . import prepare
    return prepare.cmd_prepare(args, load_manifest(tq.load(args.technique).manifest))


def _cmd_check(args) -> int:
    from . import prepare
    return prepare.cmd_check(args, load_manifest(tq.load(args.technique).manifest))


if __name__ == "__main__":
    sys.exit(main())
