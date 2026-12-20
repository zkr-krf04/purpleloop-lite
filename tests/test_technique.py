"""Configuration des techniques : T1003.001 inchangee, et une technique d'un autre type."""
import json
from pathlib import Path

import pytest

from purpleloop import experiment as ex
from purpleloop import loader, prompts, technique

GOLDEN = json.loads((Path(__file__).parent / "golden_t1003.json").read_text(encoding="utf-8"))
INV = {"evenements_lsass": 10,
       "champs_presents": {"GrantedAccess": 10, "SourceImage": 10, "SourceUser": 1, "UtcTime": 10,
                           "CallTrace": 10, "TargetImage": 10},
       "GrantedAccess": {"0x1010": 3, "0x1000": 2},
       "CallTrace_modules": {"ntdll.dll": 10, "unknown": 2, "kernelbase.dll": 5}}
EVENTS = {"X1": [{"GrantedAccess": "0x1010", "TargetImage": r"C:\Windows\system32\lsass.exe",
                  "CallTrace": r"C:\Windows\SYSTEM32\ntdll.dll+9d4e4|C:\x\dbghelp.dll+1|UNKNOWN(000)"}]}


def attempt():
    return ex.Attempt(run=1, iteration=1, valid=True, pos_detected=1, pos_total=2, missed=["X1"],
                      neg_flagged=0, neg_total=1, ben_alertes=69, ben_per_100=1.49,
                      ben_masks={"0x101000": 69}, warnings=["w"])


def ps_technique(tmp_path):
    return technique.from_dict({
        "id": "T9999.001", "nom": "Essai", "description": "Une technique d'essai.",
        "logsource": {"product": "windows", "category": "process_creation"}, "event_id": 1,
        "champ_cible": "Image", "cible_finit_par": ["powershell.exe", "pwsh.exe"],
        "libelle_evenements": "lancements de PowerShell", "unite": "lancements de PowerShell",
        "unite_courte": "lancements PowerShell", "contexte_champ": "ParentImage",
        "contexte_mode": "nom_fichier", "retour_benin": "comptes"}, tmp_path)


# --- T1003.001 : sorties identiques a celles d'avant la configuration (resultats publies) ---
def test_t1003_prompt_identique():
    assert prompts.build_task_prompt(technique.load("T1003.001"), INV) == GOLDEN["task"]


def test_t1003_retour_identique():
    ctx = ex.Context(inventory=INV, events=EVENTS, pos_ids=["X1", "X2"], neg_ids=["N"], rules_dir=None, tag="t")
    assert ex.build_feedback(attempt(), ctx) == GOLDEN["feedback"]


def test_t1003_inventaire_identique():
    raw = [{"Event": {"EventData": e}} for e in EVENTS["X1"]] + [{"Event": {"EventData": {"TargetImage": "x.exe"}}}]
    inv = loader.build_inventory({"X1": loader.lsass_access_events(raw)})
    old = dict(GOLDEN["inventory"])
    assert loader.total_events(inv) == old.pop("evenements_lsass")
    assert {k: v for k, v in inv.items() if k not in ("technique", "evenements_cibles")} == old


def test_t1003_fichiers_historiques():
    t = technique.load("T1003.001")
    assert t.split_file.name == "split_T1003_001.json" and t.role_positif == "positif_T1003_001"
    assert t.inventory_file.name == "inventaire_champs_dev.json"
    assert t.counts_cache.name == "benign_lsass_counts.json" and t.search_expr == "Event.System.EventID: =10"
    assert loader.SPLIT_FILE == t.split_file and loader.PINNED_DEV == ("G1",)


# --- Une technique d'un autre type, sans toucher au code ---
def test_autre_technique_evenements_et_inventaire(tmp_path):
    t = ps_technique(tmp_path)
    raw = [{"Event": {"EventData": {"Image": r"C:\W\PowerShell.EXE", "ParentImage": r"C:\W\cmd.exe"}}},
           {"Event": {"EventData": {"Image": r"C:\W\notepad.exe"}}}]
    events = t.target_events(raw)
    assert len(events) == 1
    inv = loader.build_inventory({"X": events}, t)
    assert inv["evenements_cibles"] == 1 and inv["ParentImage_noms"] == {"cmd.exe": 1}
    p = prompts.build_task_prompt(t, inv)
    assert "category=process_creation" in p and "1 lancements de PowerShell" in p and "GrantedAccess" not in p
    assert t.split_file == tmp_path / "reports" / "split_T9999_001.json"


def test_autre_technique_retour_benin_sans_valeurs(tmp_path):
    t = ps_technique(tmp_path)
    ctx = ex.Context(inventory={}, events={}, pos_ids=["X"], neg_ids=[], rules_dir=None, tag="t", tech=t)
    a = attempt()
    a.missed, a.ben_masks = [], {"commande secrete": 69}
    text = " ".join(ex.build_feedback(a, ctx))
    assert "69 alertes" in text and "pour 100 lancements de PowerShell" in text
    assert "commande secrete" not in text and "GrantedAccess" not in text


@pytest.mark.parametrize("bad", [{"contexte_mode": "autre"}, {"retour_benin": "tout"}, {"inconnu": 1}])
def test_configuration_invalide(tmp_path, bad):
    base = {k: v for k, v in technique.load().__dict__.items() if k in technique._REQUIRED}
    base["cible_finit_par"] = list(base["cible_finit_par"])
    with pytest.raises(ValueError):
        technique.from_dict({**base, **bad}, tmp_path)


def test_technique_inconnue():
    with pytest.raises(FileNotFoundError, match="T1003.001"):
        technique.load("T0000.000")
