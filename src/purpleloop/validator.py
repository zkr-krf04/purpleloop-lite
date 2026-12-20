"""validator.py : valide une regle Sigma produite par le LLM, avant tout test Chainsaw.

Le texte du LLM est une donnee non fiable : YAML charge en mode sur, taille bornee,
aucune execution. Les messages d'erreur sont courts et en francais car ils sont
renvoyes au LLM dans la boucle de correction.

Controles :
  1. taille et YAML (safe_load, un seul document, une table de cles) ;
  2. pySigma : structure de la regle, modificateurs, UUID, niveau... et analyse
     explicite de la condition (pySigma 2.x ne la verifie pas dans .errors) ;
  3. logsource attendue pour la technique ;
  4. valeurs numeriques non quotees (0x1010 serait lu comme l'entier 4112) ;
  5. champs utilises : presents dans l'inventaire du dev et pas trop rares
     (un champ absent d'un evenement peut bloquer Chainsaw : risque R2).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

import yaml
from sigma.rule import SigmaRule

MAX_BYTES = 20_000
MIN_COVERAGE = 0.5
DEFAULT_LOGSOURCE = {"product": "windows", "category": "process_access"}  # T1003.001 ; les experiences passent celle de la technique
_RESERVED = {"condition", "timeframe"}
_FENCE = re.compile(r"```(?:ya?ml)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


@dataclass
class ValidationResult:
    ok: bool
    errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    fields: list = field(default_factory=list)

    def feedback(self) -> str:
        """Texte renvoye au LLM : erreurs seulement, une par ligne."""
        return "\n".join(f"- {e}" for e in self.errors)


def extract_yaml(text: str) -> str:
    """Retire une eventuelle cloture ```yaml ... ``` autour de la reponse."""
    m = _FENCE.search(text)
    return (m.group(1) if m else text).strip()


def _short(msg: object, n: int = 160) -> str:
    s = " ".join(str(msg).split())
    return s if len(s) <= n else s[: n - 1] + "…"


def fields_used(detection: dict) -> list:
    """Noms de champs utilises dans les blocs de detection (modificateurs retires)."""
    names = set()
    for key, block in detection.items():
        if key in _RESERVED:
            continue
        maps = block if isinstance(block, list) else [block]
        for item in maps:
            if isinstance(item, dict):
                names.update(str(k).split("|")[0] for k in item)
    return sorted(names)


def numeric_values(detection: dict) -> list:
    """(champ, valeur) dont la valeur est un entier ou un flottant YAML.

    Piege frequent : 0x1010 sans guillemets est lu comme l'entier 4112, que
    pySigma accepte mais qui ne correspond jamais a la chaine "0x1010" du journal.
    """
    found = []
    for key, block in detection.items():
        if key in _RESERVED:
            continue
        for item in (block if isinstance(block, list) else [block]):
            if not isinstance(item, dict):
                continue
            for name, value in item.items():
                for v in (value if isinstance(value, list) else [value]):
                    if isinstance(v, (int, float)) and not isinstance(v, bool):
                        found.append((str(name).split("|")[0], v))
    return found


def _check_fields(names, inventory, min_coverage, errors, warnings):
    # nombre d'evenements cibles (cle historique de T1003.001 acceptee)
    total = inventory.get("evenements_cibles", inventory.get("evenements_lsass", 0)) or 0
    present = inventory.get("champs_presents", {})
    for name in names:
        count = present.get(name)
        if count is None:
            errors.append(f"Champ '{name}' absent des donnees ; champs disponibles : {', '.join(sorted(present))}")
        elif total and count / total < min_coverage:
            errors.append(
                f"Champ '{name}' present dans {count} evenement(s) sur {total} seulement : a eviter"
            )
        elif total and count < total:
            warnings.append(f"Champ '{name}' present dans {count}/{total} evenements")


def validate_rule(
    text: str,
    inventory: dict | None = None,
    logsource: dict | None = None,
    min_coverage: float = MIN_COVERAGE,
    max_bytes: int = MAX_BYTES,
) -> ValidationResult:
    errors, warnings = [], []
    logsource = DEFAULT_LOGSOURCE if logsource is None else logsource

    if not text or not text.strip():
        return ValidationResult(False, ["Reponse vide"])
    if len(text.encode("utf-8")) > max_bytes:
        return ValidationResult(False, [f"Regle trop longue (> {max_bytes} octets)"])

    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        return ValidationResult(False, [f"YAML invalide : {_short(exc)}"])
    if len(docs) != 1 or not isinstance(docs[0], dict):
        return ValidationResult(False, ["Une seule regle YAML (une table de cles) est attendue"])
    doc = docs[0]

    try:
        rule = SigmaRule.from_yaml(text, collect_errors=True)
    except Exception as exc:  # noqa: BLE001 - toute erreur de pySigma devient un retour au LLM
        return ValidationResult(False, [f"Regle Sigma invalide : {_short(exc)}"])
    errors.extend(f"{type(e).__name__} : {_short(e)}" for e in rule.errors)

    if not errors:
        try:
            for cond in rule.detection.parsed_condition:
                _ = cond.parsed
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Condition invalide : {_short(exc)}")

    ls = doc.get("logsource")
    if isinstance(ls, dict):
        for key, expected in logsource.items():
            if ls.get(key) != expected:
                errors.append(f"logsource.{key} doit valoir '{expected}'")
    else:
        errors.append("logsource manquante")

    detection = doc.get("detection")
    used = fields_used(detection) if isinstance(detection, dict) else []
    if isinstance(detection, dict):
        for name, value in numeric_values(detection):
            hint = f" (ecris '{hex(value)}' entre guillemets si c'etait une valeur hexadecimale)" if isinstance(value, int) else ""
            errors.append(f"Valeur numerique non quotee pour '{name}' : {value}{hint}")
    if inventory is not None:
        _check_fields(used, inventory, min_coverage, errors, warnings)

    return ValidationResult(not errors, errors, warnings, used)
