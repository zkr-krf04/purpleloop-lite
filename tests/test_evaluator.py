import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import evaluator  # noqa: E402
import loader  # noqa: E402


def fake(returncode=0, stdout="", stderr=""):
    def runner(cmd, **kw):
        return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)
    return runner


EVT = Path("x.evtx")
ARGS = (Path("c.exe"), EVT, Path("r.yml"), Path("m.yml"))


def test_zero_alerte():
    r = fake(stdout="[]", stderr="[+] 0 Detections found on 0 documents")
    assert evaluator.run_hunt(*ARGS, runner=r) == 0


def test_deux_alertes():
    r = fake(stdout='[{"a":1},{"a":2}]', stderr="[+] 2 Detections found on 2 documents")
    assert evaluator.run_hunt(*ARGS, runner=r) == 2


def test_code_de_sortie_non_nul():
    with pytest.raises(RuntimeError):
        evaluator.run_hunt(*ARGS, runner=fake(returncode=1, stderr="Acces refuse"))


def test_incoherence_json_resume():
    r = fake(stdout="[]", stderr="[+] 3 Detections found on 3 documents")
    with pytest.raises(RuntimeError):
        evaluator.run_hunt(*ARGS, runner=r)


def test_evaluate_continue_apres_erreur(tmp_path, monkeypatch):
    monkeypatch.setattr(loader, "NEUTRAL_DIR", tmp_path)
    (tmp_path / "X1.evtx").write_bytes(b"")
    res = evaluator.evaluate(Path("r.yml"), ["X1", "X2"], Path("c.exe"), Path("m.yml"),
                             runner=fake(stdout="[]", stderr="[+] 0 Detections found on 0 documents"))
    assert res["X1"] == {"alertes": 0}
    assert "erreur" in res["X2"]  # copie neutre absente
    s = evaluator.summarize(res)
    assert s["erreurs"] == 1 and s["fichiers_avec_alerte"] == 0


def test_resume():
    s = evaluator.summarize({"a": {"alertes": 2}, "b": {"alertes": 0}, "c": {"erreur": "x"}})
    assert s == {"fichiers": 3, "fichiers_avec_alerte": 1, "alertes_total": 2, "erreurs": 1}


def test_test_bloque_sans_drapeau():
    split = {"dev": {"echantillons": ["X1"]}, "test": {"echantillons": ["X2"]}}
    with pytest.raises(PermissionError):
        evaluator.select_ids("test", split, allow_test=False)
    assert evaluator.select_ids("test", split, allow_test=True) == ["X2"]
    assert evaluator.select_ids("dev", split, allow_test=False) == ["X1"]
