import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import loader  # noqa: E402


def mk(sid, groupe, detections, role=loader.ROLE_POSITIF):
    return loader.Sample(sid, "T", "o.evtx", "h", detections, 1, groupe, role)


@pytest.fixture
def samples():
    # Meme structure que le manifeste reel : G1 (3 fichiers, 1 detecte), G2 (2/2),
    # G3-G5 detectes, G6 et G7 entierement rates, + bruit a ignorer.
    return [
        mk("X017", "G1", 0), mk("X043", "G1", 0), mk("X047", "G1", 1),
        mk("X037", "G2", 1), mk("X057", "G2", 1),
        mk("X042", "G3", 8), mk("X041", "G4", 2), mk("X046", "G5", 3),
        mk("X027", "G6", 0), mk("X051", "G7", 0),
        mk("X007", "", 0, role="ambigu_exclu"),
        mk("X001", "", 0, role="autre_technique"),
    ]


def test_aucun_groupe_des_deux_cotes(samples):
    sp = loader.split_groups(samples)
    assert not set(sp.dev_groups) & set(sp.test_groups)
    assert set(sp.dev_groups) | set(sp.test_groups) == {f"G{i}" for i in range(1, 8)}


def test_g1_toujours_en_dev(samples):
    for seed in range(1, 30):
        assert "G1" in loader.split_groups(samples, seed=seed).dev_groups


def test_le_test_contient_un_groupe_rate_par_la_regle(samples):
    for seed in range(1, 30):
        sp = loader.split_groups(samples, seed=seed)
        assert {"G6", "G7"} & set(sp.test_groups)


def test_deterministe(samples):
    assert loader.split_groups(samples) == loader.split_groups(samples)


def test_ignore_ambigus_et_autres(samples):
    d = loader.split_to_dict(samples, loader.split_groups(samples))
    ids = set(d["dev"]["echantillons"]) | set(d["test"]["echantillons"])
    assert len(ids) == 10
    assert "X007" not in ids and "X001" not in ids


def test_contrainte_impossible(samples):
    only_detected = [s for s in samples if s.detections > 0 or s.role != loader.ROLE_POSITIF]
    only_detected.append(mk("X999", "G1", 0))
    with pytest.raises(ValueError):
        loader.split_groups(only_detected)


def test_positif_sans_groupe_refuse():
    with pytest.raises(ValueError):
        loader.by_group([mk("X1", "", 0)])


def test_manifeste_avec_bom(tmp_path):
    p = tmp_path / "m.csv"
    p.write_text(
        '\ufeff"Id","Tactique","Original","Sha256","Detections","Eid10Lsass","Groupe","Role"\n'
        '"X001","CA","a.evtx","AB","2","3","G1","positif_T1003_001"\n'
        '"X002","CA","b.evtx","CD","0","0","","autre_technique"\n',
        encoding="utf-8",
    )
    rows = loader.load_manifest(p)
    assert rows[0].id == "X001" and rows[0].detections == 2 and rows[0].groupe == "G1"
    assert rows[1].groupe == ""


def test_manifeste_erreur_refuse(tmp_path):
    p = tmp_path / "m.csv"
    p.write_text(
        '"Id","Tactique","Original","Sha256","Detections","Eid10Lsass","Groupe","Role"\n'
        '"X001","CA","a.evtx","AB","ERREUR","3","G1","positif_T1003_001"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        loader.load_manifest(p)


def test_parse_search_output():
    assert loader.parse_search_output("") == []
    assert loader.parse_search_output("[+] rien\n") == []
    out = '[{"Event":{"EventData":{"TargetImage":"C:\\\\Windows\\\\system32\\\\lsass.exe"}}}]\n[+] fin'
    assert len(loader.parse_search_output(out)) == 1


def test_inventaire():
    ev = [
        {"Event": {"EventData": {"TargetImage": r"C:\Windows\system32\lsass.exe",
                                  "GrantedAccess": "0x1010", "SourceImage": r"C:\x\Tool.exe",
                                  "CallTrace": r"C:\Windows\SYSTEM32\ntdll.dll+4595c|C:\x\Tool.exe+5c5a9"}}},
        {"Event": {"EventData": {"TargetImage": r"C:\Windows\system32\notepad.exe"}}},
    ]
    inv = loader.build_inventory({"X1": loader.lsass_access_events(ev)})
    assert inv["evenements_lsass"] == 1
    assert "SourceUser" not in inv["champs_presents"]
    assert inv["GrantedAccess"] == {"0x1010": 1}
    assert inv["CallTrace_modules"]["ntdll.dll"] == 1
