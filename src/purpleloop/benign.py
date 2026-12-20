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

from . import evaluator, loader

BENIGN_DIR = loader.ROOT / "data" / "benign"
BENIGN_MANIFEST = loader.ROOT / "reports" / "benign_manifest.csv"
COUNTS_CACHE = loader.ROOT / "reports" / "benign_lsass_counts.json"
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


def lsass_access_count(chainsaw: Path, bf: BenignFile, cache: Path = COUNTS_CACHE, search=None) -> int:
    """Nombre d'acces Sysmon 10 vers lsass.exe dans le fichier (mis en cache par empreinte)."""
    search = search or (lambda c, p: loader.run_search(c, p, timeout=900))
    data = json.loads(cache.read_text(encoding="utf-8")) if cache.exists() else {}
    key = bf.sha256.upper()
    if key not in data:
        data[key] = len(loader.lsass_access_events(search(chainsaw, bf.path)))
        cache.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return data[key]


def alert_masks(detections: list) -> Counter:
    """Masques GrantedAccess des evenements en alerte (rien d'autre)."""
    masks = Counter()
    for det in detections:
        d = det.get("document", {}).get("data", {}).get("Event", {}).get("EventData", {})
        if "GrantedAccess" in d:
            masks[str(d["GrantedAccess"]).lower()] += 1
    return masks


def rates(alertes: int, evenements: int, acces: int) -> dict:
    return {
        "pour_10000_evenements": round(alertes / evenements * 10000, 3) if evenements else None,
        "pour_100_acces": round(alertes / acces * 100, 3) if acces else None,
    }


def evaluate_benign(rule: Path, files: list, chainsaw: Path, mapping: Path,
                    hunt=None, count=None) -> dict:
    hunt = hunt or (lambda c, p, r, m: evaluator.hunt_json(c, p, r, m, timeout=900))
    count = count or lsass_access_count
    per_file, masks = {}, Counter()
    try:
        for bf in files:
            verify(bf)
            detections = hunt(chainsaw, bf.path, rule, mapping)
            masks.update(alert_masks(detections))
            per_file[bf.id] = {"alertes": len(detections), "evenements": bf.evenements,
                               "acces_lsass": count(chainsaw, bf)}
    except (RuntimeError, FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return {"erreur": str(exc)[:300]}
    alertes = sum(v["alertes"] for v in per_file.values())
    events = sum(v["evenements"] for v in per_file.values())
    access = sum(v["acces_lsass"] for v in per_file.values())
    return {"fichiers": per_file, "alertes": alertes, "evenements": events, "acces_lsass": access,
            **rates(alertes, events, access), "masques_en_alerte": dict(masks.most_common())}
