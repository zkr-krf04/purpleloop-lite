"""Preparation reproductible des echantillons d'attaque.

Les journaux publics d'EVTX-ATTACK-SAMPLES portent des noms d'outils offensifs : Windows Defender
bloque les commandes qui les citent. Le banc travaille donc sur des copies a identifiant neutre
(data/neutral_all/X001.evtx...). Le manifeste (reports/manifest_all.csv) fait le lien entre chaque
identifiant, le fichier d'origine (dossier de tactique + nom) et son empreinte SHA-256.

  purpleloop data prepare   recree les copies neutres depuis un clone du depot source, en
                            verifiant la version du clone et l'empreinte de chaque fichier ;
  purpleloop data check     verifie les copies neutres existantes (sans le depot source).

Les versions des sources et des outils sont figees dans reports/sources.json.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

from .paths import ROOT

SOURCES_FILE = ROOT / "reports" / "sources.json"
SOURCE_DIR = ROOT / "data" / "EVTX-ATTACK-SAMPLES"
NEUTRAL_DIR = ROOT / "data" / "neutral_all"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def load_sources(path: Path = SOURCES_FILE) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def git_commit(repo: Path) -> str | None:
    """Commit du clone (None si git est absent ou si ce n'est pas un depot)."""
    try:
        out = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                             text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def index_source(source_dir: Path) -> dict:
    """(dossier de tactique, nom du fichier) -> chemin, pour les .evtx sous un dossier de tactique."""
    index, duplicates = {}, set()
    for p in sorted(source_dir.rglob("*.evtx")):
        rel = p.relative_to(source_dir)
        if len(rel.parts) < 2 or rel.parts[0].startswith("."):
            continue  # fichier a la racine du depot, ou dossier technique (.git)
        key = (rel.parts[0], p.name)
        if key in index:
            duplicates.add(key)
        index[key] = p
    if duplicates:
        raise ValueError(f"Noms en double dans le depot source (correspondance ambigue) : {sorted(duplicates)}")
    return index


def prepare(samples, source_dir: Path, out_dir: Path) -> dict:
    """Copie chaque fichier du manifeste sous son identifiant neutre, apres controle de l'empreinte."""
    index = index_source(source_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = {"copies": [], "deja_conformes": [], "absents_de_la_source": [], "empreinte_differente": []}
    for s in samples:
        target = out_dir / f"{s.id}.evtx"
        if target.exists() and sha256(target) == s.sha256.upper():
            report["deja_conformes"].append(s.id)
            continue
        src = index.get((s.tactique, s.original))
        if src is None:
            report["absents_de_la_source"].append(s.id)
        elif sha256(src) != s.sha256.upper():
            report["empreinte_differente"].append(s.id)  # version differente du depot source
        else:
            shutil.copyfile(src, target)
            report["copies"].append(s.id)
    return report


def check(samples, out_dir: Path) -> dict:
    """Controle des copies neutres : presence et empreinte."""
    report = {"conformes": [], "absents": [], "empreinte_differente": []}
    for s in samples:
        target = out_dir / f"{s.id}.evtx"
        if not target.exists():
            report["absents"].append(s.id)
        elif sha256(target) != s.sha256.upper():
            report["empreinte_differente"].append(s.id)
        else:
            report["conformes"].append(s.id)
    return report


def _problems(report: dict) -> int:
    keys = ("absents_de_la_source", "empreinte_differente", "absents")
    return sum(len(report.get(k, [])) for k in keys)


def _print(report: dict, total: int) -> None:
    for key, ids in report.items():
        shown = ", ".join(ids[:10]) + (" ..." if len(ids) > 10 else "")
        print(f"{key:22} {len(ids):4}" + (f"   {shown}" if ids and key not in ("copies", "deja_conformes", "conformes") else ""))
    print(f"total                  {total:4}")


def cmd_prepare(args, samples) -> int:
    source_dir = Path(args.source) if args.source else SOURCE_DIR
    if not source_dir.exists():
        print(f"Depot source absent : {source_dir}")
        print("Voir reports/sources.json pour l'adresse et le commit a cloner.")
        return 1
    expected = load_sources()["evtx_attack_samples"]["commit"]
    found = git_commit(source_dir)
    if found != expected:
        print(f"Commit du depot source : {found or 'inconnu'} ; attendu : {expected}")
        if not args.allow_other_commit:
            print("Arret : les empreintes risquent de differer (--allow-other-commit pour passer outre).")
            return 1
    report = prepare(samples, source_dir, Path(args.out) if args.out else NEUTRAL_DIR)
    _print(report, len(samples))
    return 1 if _problems(report) else 0


def cmd_check(args, samples) -> int:
    report = check(samples, Path(args.out) if args.out else NEUTRAL_DIR)
    _print(report, len(samples))
    ok = len(report["conformes"])
    print(f"{ok}/{len(samples)} copies neutres conformes au manifeste")
    return 1 if _problems(report) else 0
