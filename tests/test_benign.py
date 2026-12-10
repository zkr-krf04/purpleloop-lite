import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import benign  # noqa: E402
import evaluator  # noqa: E402


def det(mask, source=r"C:\Users\secret\prog.exe"):
    return {"document": {"data": {"Event": {"EventData": {"GrantedAccess": mask, "SourceImage": source}}}}}


def bf(tmp_path, name="d.evtx", events=1000, content=b"abc"):
    path = tmp_path / name
    path.write_bytes(content)
    return benign.BenignFile("dev", name, events, benign.file_sha256(path), "dev"), path


@pytest.fixture(autouse=True)
def isolate(monkeypatch, tmp_path):
    monkeypatch.setattr(benign, "BENIGN_DIR", tmp_path)
    benign._VERIFIED.clear()


def test_manifeste_avec_bom_et_role(tmp_path):
    m = tmp_path / "m.csv"
    m.write_text('\ufeff"Id","Machine","Fichier","Evenements","Sha256","Role"\n'
                 '"A","z","a.evtx","10","AB","hors_T1003"\n'
                 '"dev","z","d.evtx","55945","CD","dev"\n'
                 '"test","z","t.evtx","106290","EF","test"\n', encoding="utf-8")
    files = benign.load_benign("dev", m)
    assert [f.fichier for f in files] == ["d.evtx"] and files[0].evenements == 55945
    with pytest.raises(ValueError):
        benign.load_benign("inconnu", m)


def test_empreinte_modifiee_refusee(tmp_path):
    f, path = bf(tmp_path)
    benign.verify(f)
    benign._VERIFIED.clear()
    path.write_bytes(b"modifie")
    with pytest.raises(RuntimeError, match="modifie"):
        benign.verify(f)


def test_masques_sans_chemins():
    m = benign.alert_masks([det("0x1000"), det("0x1000"), det("0x1410")])
    assert dict(m) == {"0x1000": 2, "0x1410": 1}
    assert "secret" not in json.dumps(dict(m))


def test_taux():
    r = benign.rates(5, 1000, 50)
    assert r == {"pour_10000_evenements": 50.0, "pour_100_acces": 10.0}
    assert benign.rates(0, 0, 0) == {"pour_10000_evenements": None, "pour_100_acces": None}


def test_evaluation_agregee(tmp_path):
    f, _ = bf(tmp_path, events=2000)
    res = benign.evaluate_benign(Path("r.yml"), [f], Path("c"), Path("m"),
                                 hunt=lambda c, p, r, m: [det("0x1000")] * 4,
                                 count=lambda c, b: 200)
    assert res["alertes"] == 4 and res["evenements"] == 2000 and res["acces_lsass"] == 200
    assert res["pour_100_acces"] == 2.0 and res["pour_10000_evenements"] == 20.0
    assert res["masques_en_alerte"] == {"0x1000": 4}
    assert "secret" not in json.dumps(res)


def test_erreur_chainsaw_remontee(tmp_path):
    f, _ = bf(tmp_path)
    def boom(*a):
        raise RuntimeError("Chainsaw code 1")
    res = benign.evaluate_benign(Path("r.yml"), [f], Path("c"), Path("m"), hunt=boom, count=lambda c, b: 1)
    assert "erreur" in res and "alertes" not in res


def test_comptage_acces_en_cache(tmp_path):
    f, _ = bf(tmp_path)
    calls = []
    def search(c, p):
        calls.append(p)
        return [{"Event": {"EventData": {"TargetImage": r"C:\Windows\system32\lsass.exe"}}},
                {"Event": {"EventData": {"TargetImage": r"C:\x\autre.exe"}}}]
    cache = tmp_path / "cache.json"
    assert benign.lsass_access_count(Path("c"), f, cache, search) == 1
    assert benign.lsass_access_count(Path("c"), f, cache, search) == 1
    assert len(calls) == 1


def test_hunt_json_renvoie_la_liste():
    out = '[{"a": 1}, {"a": 2}]'
    runner = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, out, "[+] 2 Detections found on 2 documents")  # noqa: E731
    assert len(evaluator.hunt_json(Path("c"), Path("x.evtx"), Path("r"), Path("m"), runner=runner)) == 2
