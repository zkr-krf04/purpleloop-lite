import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import validator as v  # noqa: E402

INV = {
    "evenements_lsass": 10,
    "champs_presents": {"TargetImage": 10, "GrantedAccess": 10, "SourceImage": 10,
                        "CallTrace": 10, "SourceUser": 1, "UtcTime": 10, "RuleName": 8},
}

GOOD = """title: Acces suspect a LSASS
id: 5ef9853e-4d0e-4a70-846f-a9ca37d876da
status: experimental
logsource:
  category: process_access
  product: windows
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess|contains:
      - '0x1010'
      - '0x1410'
  condition: selection
level: medium
"""


def check(text, **kw):
    return v.validate_rule(text, INV, **kw)


def test_regle_valide():
    r = check(GOOD)
    assert r.ok and r.errors == []
    assert r.fields == ["GrantedAccess", "TargetImage"]


def test_condition_inconnue():
    r = check(GOOD.replace("condition: selection", "condition: selection and not nope"))
    assert not r.ok and any("Condition invalide" in e for e in r.errors)


def test_modificateur_inconnu():
    r = check(GOOD.replace("endswith", "endswithh"))
    assert not r.ok and any("endswithh" in e for e in r.errors)


def test_titre_manquant_et_uuid_invalide():
    assert not check(GOOD.replace("title: Acces suspect a LSASS\n", "")).ok
    assert not check(GOOD.replace("5ef9853e-4d0e-4a70-846f-a9ca37d876da", "xyz")).ok


def test_mauvaise_logsource():
    r = check(GOOD.replace("process_access", "process_creation"))
    assert not r.ok and any("logsource.category" in e for e in r.errors)


def test_champ_rare_refuse():
    bad = GOOD.replace("  condition: selection",
                       "  filter:\n    SourceUser|contains: 'AUTORI'\n  condition: selection and not filter")
    r = check(bad)
    assert not r.ok and any("SourceUser" in e and "1 evenement" in e for e in r.errors)


def test_champ_inconnu_refuse_et_liste_les_champs_disponibles():
    r = check(GOOD.replace("GrantedAccess|contains", "Inconnu|contains"))
    assert not r.ok
    assert any("Inconnu" in e and "GrantedAccess" in e for e in r.errors)


def test_champ_partiel_donne_un_avertissement():
    r = check(GOOD.replace("TargetImage|endswith: '\\lsass.exe'",
                           "TargetImage|endswith: '\\lsass.exe'\n    RuleName: 'x'"))
    assert r.ok and any("RuleName" in w for w in r.warnings)


def test_yaml_invalide_et_etiquette_python_refuses():
    assert not check("a: [1, 2").ok
    assert not check("title: !!python/object/apply:os.system ['id']").ok


def test_plusieurs_documents_refuses():
    assert not check(GOOD + "---\n" + GOOD).ok


def test_taille_et_vide():
    assert not check("").ok
    assert not check(GOOD, max_bytes=50).ok


def test_detection_liste_de_tables_et_mots_cles():
    d = {"sel": [{"A|contains": "x"}, {"B": "y"}], "kw": ["mot1", "mot2"], "condition": "sel or kw"}
    assert v.fields_used(d) == ["A", "B"]


def test_extract_yaml():
    assert v.extract_yaml("Voici :\n```yaml\ntitle: x\n```\nfin") == "title: x"
    assert v.extract_yaml("title: x") == "title: x"


def test_feedback_pour_le_llm():
    r = check(GOOD.replace("endswith", "endswithh"))
    assert r.feedback().startswith("- ")


def test_hexadecimal_sans_guillemets_refuse():
    bad = GOOD.replace("      - '0x1010'\n      - '0x1410'", "      - 0x1010\n      - 0x1410")
    r = check(bad)
    assert not r.ok
    assert any("GrantedAccess" in e and "4112" in e and "'0x1010'" in e for e in r.errors)


def test_hexadecimal_quote_accepte():
    assert check(GOOD).ok


def test_numeric_values():
    d = {"a": {"X|contains": [1, "y"]}, "b": [{"Z": 2.5}, {"W": True}], "condition": "a"}
    assert v.numeric_values(d) == [("X", 1), ("Z", 2.5)]
