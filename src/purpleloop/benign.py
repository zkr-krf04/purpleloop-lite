"""benign.py : evaluation d'une regle sur le corpus benin (journaux Sysmon du PC).

Le corpus est fige : chaque fichier est verifie par son empreinte SHA-256 (manifeste
reports/benign_manifest.csv) avant usage. Les resultats ne contiennent que des
comptes et des masques GrantedAccess : jamais de chemins de programmes ni de noms
d'utilisateur, car ils peuvent etre renvoyes au LLM (l'offre gratuite de Gemini peut
utiliser les contenus pour ameliorer les produits Google).
"""
from __future__ import annotations

import csv
import hashlib
import json
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from . import evaluator, loader, technique

BENIGN_DIR = loader.ROOT / "data" / "benign"
BENIGN_MANIFEST = loader.ROOT / "reports" / "benign_manifest.csv"
COUNTS_CACHE = technique.load().counts_cache  # T1003.001 ; chaque technique a son cache
ROLES = ("dev", "test")
_VERIFIED: set = set()


@dataclass(frozen=True)
class BenignFile:
    id: str
    fichier: str
    evenements: int
    sha256: str
    role: str

    @property
    def path(self) -> Path:
        return BENIGN_DIR / self.fichier


def load_benign(role: str, manifest: Path = BENIGN_MANIFEST) -> list:
    if role not in ROLES:
        raise ValueError(f"Role benin inconnu : {role}")
    out = []
    with open(manifest, encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            if (row.get("Role") or "").strip() == role:
                out.append(BenignFile(row["Id"], row["Fichier"], int(row["Evenements"]),
                                      row["Sha256"].strip(), role))
    if not out:
        raise ValueError(f"Aucun fichier benin de role '{role}' dans le manifeste")
    return out


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def verify(bf: BenignFile) -> None:
    """Le corpus est fige : une empreinte differente arrete l'evaluation."""
    if bf.path in _VERIFIED:
        return
    if not bf.path.exists():
        raise FileNotFoundError(f"Fichier benin absent : {bf.fichier}")
    if file_sha256(bf.path) != bf.sha256.upper():
        raise RuntimeError(f"Empreinte differente pour {bf.fichier} : le corpus a ete modifie")
    _VERIFIED.add(bf.path)


def target_count(chainsaw: Path, bf: BenignFile, tech: technique.Technique | None = None,
                 cache: Path | None = None, search=None) -> int:
    """Nombre d'evenements cibles de la technique dans le fichier (mis en cache par empreinte)."""
    tech = tech or technique.load()
    cache = cache or tech.counts_cache
    search = search or (lambda c, p: loader.run_search(c, p, tech.search_expr, timeout=900))
    data = json.loads(cache.read_text(encoding="utf-8")) if cache.exists() else {}
    key = bf.sha256.upper()
    if key not in data:
        data[key] = len(tech.target_events(search(chainsaw, bf.path)))
        cache.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return data[key]


def lsass_access_count(chainsaw: Path, bf: BenignFile, cache: Path = COUNTS_CACHE, search=None) -> int:
    """Acces a lsass.exe (T1003.001) : nom historique de target_count."""
    return target_count(chainsaw, bf, technique.load("T1003.001"), cache, search)


def alert_masks(detections: list, field: str = "GrantedAccess") -> Counter:
    """Valeurs d'un champ des evenements en alerte (rien d'autre). Pour T1003.001 : les masques d'acces."""
    masks = Counter()
    for det in detections:
        d = det.get("document", {}).get("data", {}).get("Event", {}).get("EventData", {})
        if field in d:
            masks[str(d[field]).lower()] += 1
    return masks


def rates(alertes: int, evenements: int, acces: int) -> dict:
    return {
        "pour_10000_evenements": round(alertes / evenements * 10000, 3) if evenements else None,
        "pour_100_acces": round(alertes / acces * 100, 3) if acces else None,
    }


def evaluate_benign(rule: Path, files: list, chainsaw: Path, mapping: Path,
                    hunt=None, count=None, tech: technique.Technique | None = None) -> dict:
    """Alertes sur le corpus benin. Les cles 'acces_lsass' et 'pour_100_acces' gardent leur nom
    historique : elles designent les evenements cibles de la technique (acces a LSASS pour T1003.001)."""
    tech = tech or technique.load()
    hunt = hunt or (lambda c, p, r, m: evaluator.hunt_json(c, p, r, m, timeout=900))
    count = count or (lambda c, bf: target_count(c, bf, tech))
    # On ne garde les valeurs du champ cle que si la technique l'autorise (jamais de texte libre)
    keep_values = tech.retour_benin == "valeurs" and tech.champ_cle
    per_file, masks = {}, Counter()
    try:
        for bf in files:
            verify(bf)
            detections = hunt(chainsaw, bf.path, rule, mapping)
            if keep_values:
                masks.update(alert_masks(detections, tech.champ_cle))
            per_file[bf.id] = {"alertes": len(detections), "evenements": bf.evenements,
                               "acces_lsass": count(chainsaw, bf)}
    except (RuntimeError, FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return {"erreur": str(exc)[:300]}
    alertes = sum(v["alertes"] for v in per_file.values())
    events = sum(v["evenements"] for v in per_file.values())
    access = sum(v["acces_lsass"] for v in per_file.values())
    return {"fichiers": per_file, "alertes": alertes, "evenements": events, "acces_lsass": access,
            **rates(alertes, events, access), "masques_en_alerte": dict(masks.most_common())}
