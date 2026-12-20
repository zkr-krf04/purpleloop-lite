"""Description d'une technique ATT&CK lue dans techniques/<id>.yaml.

Tout ce qui est propre a une technique (source de journaux, evenements cibles, champs, libelles,
fichiers) vit dans ce fichier de configuration : ajouter une technique ne demande pas de
modifier le code. Les valeurs par defaut de chaque module restent celles de T1003.001, la
technique des resultats publies.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from pathlib import Path

import yaml

from .paths import ROOT

TECH_DIR = ROOT / "techniques"
DEFAULT_ID = "T1003.001"
CONTEXT_MODES = ("modules_dll", "nom_fichier")
BENIGN_FEEDBACK = ("valeurs", "comptes")

_REQUIRED = ("id", "nom", "description", "logsource", "event_id", "champ_cible", "cible_finit_par",
             "libelle_evenements", "unite", "unite_courte")
_OPTIONAL = ("champ_cle", "libelle_valeurs_benignes", "retour_benin", "contexte_champ", "contexte_mode",
             "champs_noms", "groupes_dev_imposes", "manifeste", "fichier_split", "fichier_inventaire", "cache_benin")


def basename(path: str) -> str:
    return str(path).replace("\\", "/").rsplit("/", 1)[-1].lower()


@dataclass(frozen=True)
class Technique:
    id: str
    nom: str
    description: str
    logsource: dict
    event_id: int
    champ_cible: str
    cible_finit_par: tuple
    libelle_evenements: str
    unite: str
    unite_courte: str
    split_file: Path
    inventory_file: Path
    manifest: Path
    counts_cache: Path
    champ_cle: str | None = None
    libelle_valeurs_benignes: str = ""
    retour_benin: str = "comptes"
    contexte_champ: str | None = None
    contexte_mode: str | None = None
    champs_noms: tuple = ()
    groupes_dev_imposes: tuple = ()

    @property
    def slug(self) -> str:
        return self.id.replace(".", "_")

    @property
    def role_positif(self) -> str:
        return f"positif_{self.slug}"

    @property
    def search_expr(self) -> str:
        return f"Event.System.EventID: ={self.event_id}"

    def is_target(self, data: dict) -> bool:
        value = str(data.get(self.champ_cible, "")).lower()
        return any(value.endswith(s.lower()) for s in self.cible_finit_par)

    def target_events(self, events) -> list:
        """EventData des evenements cibles parmi une sortie de 'chainsaw search'."""
        out = []
        for ev in events:
            data = ev.get("Event", {}).get("EventData", {})
            if self.is_target(data):
                out.append(data)
        return out

    def context_items(self, data: dict) -> list:
        """Elements de contexte d'un evenement : modules de la pile d'appels, ou nom de fichier."""
        if not self.contexte_champ:
            return []
        raw = str(data.get(self.contexte_champ, ""))
        if self.contexte_mode == "nom_fichier":
            return [basename(raw)] if raw else []
        return [basename(f.rsplit("+", 1)[0]) for f in raw.split("|") if f]

    @property
    def context_key(self) -> str | None:
        """Cle de l'inventaire pour le contexte (CallTrace_modules pour T1003.001)."""
        if not self.contexte_champ:
            return None
        return f"{self.contexte_champ}_{'modules' if self.contexte_mode == 'modules_dll' else 'noms'}"


def from_dict(d: dict, root: Path = ROOT) -> Technique:
    missing = [k for k in _REQUIRED if k not in d]
    unknown = sorted(set(d) - set(_REQUIRED) - set(_OPTIONAL))
    if missing or unknown:
        raise ValueError(f"Technique {d.get('id', '?')} : champs manquants {missing}, inconnus {unknown}")
    mode = d.get("contexte_mode") or ("modules_dll" if d.get("contexte_champ") else None)
    if mode is not None and mode not in CONTEXT_MODES:
        raise ValueError(f"contexte_mode doit etre l'un de {CONTEXT_MODES}")
    feedback = d.get("retour_benin", "comptes")
    if feedback not in BENIGN_FEEDBACK:
        raise ValueError(f"retour_benin doit etre l'un de {BENIGN_FEEDBACK}")
    slug = str(d["id"]).replace(".", "_")
    return Technique(
        id=str(d["id"]), nom=d["nom"], description=" ".join(str(d["description"]).split()),
        logsource=dict(d["logsource"]), event_id=int(d["event_id"]), champ_cible=d["champ_cible"],
        cible_finit_par=tuple(d["cible_finit_par"]), libelle_evenements=d["libelle_evenements"],
        unite=d["unite"], unite_courte=d["unite_courte"],
        split_file=root / d.get("fichier_split", f"reports/split_{slug}.json"),
        inventory_file=root / d.get("fichier_inventaire", f"reports/inventaire_{slug}_dev.json"),
        manifest=root / d.get("manifeste", "reports/manifest_all.csv"),
        counts_cache=root / d.get("cache_benin", f"reports/benign_counts_{slug}.json"),
        champ_cle=d.get("champ_cle"), libelle_valeurs_benignes=d.get("libelle_valeurs_benignes", ""),
        retour_benin=feedback, contexte_champ=d.get("contexte_champ"), contexte_mode=mode,
        champs_noms=tuple(d.get("champs_noms", ())),
        groupes_dev_imposes=tuple(d.get("groupes_dev_imposes", ())),
    )


@cache
def load(technique_id: str = DEFAULT_ID, tech_dir: Path = TECH_DIR) -> Technique:
    path = tech_dir / f"{technique_id}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"Technique inconnue : {technique_id} (fichiers disponibles : {available(tech_dir)})")
    with open(path, encoding="utf-8") as fh:
        return from_dict(yaml.safe_load(fh), tech_dir.parent)


def available(tech_dir: Path = TECH_DIR) -> list:
    return sorted(p.stem for p in tech_dir.glob("*.yaml"))


def add_argument(parser) -> None:
    """Option --technique commune aux commandes."""
    parser.add_argument("--technique", default=DEFAULT_ID,
                        help=f"technique decrite dans techniques/<id>.yaml (defaut : {DEFAULT_ID})")
