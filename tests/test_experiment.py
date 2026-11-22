import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import experiment as ex  # noqa: E402
import llm  # noqa: E402
import prompts  # noqa: E402

INV = {
    "evenements_lsass": 10,
    "champs_presents": {"TargetImage": 10, "GrantedAccess": 10, "SourceImage": 10, "CallTrace": 10,
                        "SourceUser": 1, "UtcTime": 10},
    "GrantedAccess": {"0x1010": 3, "0x1fffff": 2},
    "SourceImage_noms": {"outil.exe": 3},
    "CallTrace_modules": {"ntdll.dll": 9, "outil.exe": 4, "kernelbase.dll": 8},
}

RULE = """title: T
id: 5ef9853e-4d0e-4a70-846f-a9ca37d876da
status: experimental
logsource:
  category: process_access
  product: windows
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess|contains: '%s'
  condition: selection
level: medium
"""


def rule(access):
    return RULE % access


class FakeLLM:
    def __init__(self, texts):
        self.texts, self.prompts = list(texts), []

    def generate(self, system, prompt):
        self.prompts.append(prompt)
        return llm.LLMReply(self.texts.pop(0), "fake", 10, 5, 0.1)


def ctx(tmp_path, neg=("N1", "N2")):
    return ex.Context(INV, {"X1": [{"GrantedAccess": "0x1010", "CallTrace": r"C:\w\ntdll.dll+1|C:\t\o.exe+2"}]},
                      ["X1", "X2"], list(neg), tmp_path, "t")


def evaluator_fake(table):
    """table : fragment de regle -> (ids detectes, ids negatifs avec alerte)."""
    def fn(path, ids):
        text = Path(path).read_text(encoding="utf-8")
        det, flagged = next((v for k, v in table.items() if k in text), ((), ()))
        if ids and ids[0].startswith("N"):
            return {i: {"alertes": 1 if i in flagged else 0} for i in ids}
        return {i: {"alertes": 1 if i in det else 0} for i in ids}
    return fn


def test_prompt_sans_noms_d_outils_et_champ_rare_signale():
    p = prompts.build_task_prompt(prompts.TECHNIQUE_T1003_001, INV)
    assert "0x1010 : 3" in p and "ntdll.dll" in p
    assert "outil.exe" not in p                       # ni SourceImage ni modules .exe
    assert "SourceUser (1/10 evenements) : RARE" in p
    assert "UtcTime" not in p


def test_tentative_invalide_pas_d_evaluation(tmp_path):
    called = []
    a = ex.run_attempt(FakeLLM(["pas du yaml: ["]), ctx(tmp_path), 1, 1, "p", lambda *x: called.append(x))
    assert not a.valid and a.errors and not called


def test_tentative_valide_compte_detections_et_negatifs(tmp_path):
    ev = evaluator_fake({"0x1010": (("X1",), ("N1",))})
    a = ex.run_attempt(FakeLLM([rule("0x1010")]), ctx(tmp_path), 1, 1, "p", ev)
    assert a.valid and a.pos_detected == 1 and a.missed == ["X2"] and a.neg_flagged == 1


def test_negatifs_ignores_si_aucune_detection(tmp_path):
    a = ex.run_attempt(FakeLLM([rule("0x9999")]), ctx(tmp_path), 1, 1, "p", evaluator_fake({}))
    assert a.pos_detected == 0 and a.neg_flagged is None


def test_regle_rejetee_par_chainsaw(tmp_path):
    ev = lambda path, ids: {i: {"erreur": "No valid detection rules"} for i in ids}  # noqa: E731
    a = ex.run_attempt(FakeLLM([rule("0x1010")]), ctx(tmp_path), 1, 1, "p", ev)
    assert a.chainsaw_error and "Chainsaw" in ex.build_feedback(a, ctx(tmp_path))[0]


def test_boucle_s_arrete_au_succes_et_renvoie_le_retour(tmp_path):
    ev = evaluator_fake({"0x1fffff": (("X1", "X2"), ())})
    client = FakeLLM(["invalide: [", rule("0x1fffff")])
    runs = ex.run_boucle(client, ctx(tmp_path), runs=1, max_iter=5, evaluate_fn=ev)
    assert len(runs[0]) == 2 and ex.is_success(runs[0][1])
    assert "Ta regle precedente" in client.prompts[1] and "Validation" in client.prompts[1]


def test_boucle_va_au_bout_et_choisit_la_meilleure(tmp_path):
    ev = evaluator_fake({"0x1010": (("X1",), ()), "0x2000": (("X1", "X2"), ("N1",))})
    client = FakeLLM([rule("0x1010"), rule("0x2000"), rule("0x9999")])
    (attempts,) = ex.run_boucle(client, ctx(tmp_path), runs=1, max_iter=3, evaluate_fn=ev)
    assert len(attempts) == 3
    best = ex.best_of(attempts)
    assert best.iteration == 1  # zero faux positif prime sur 2/2 avec un faux positif


def test_score_key_zero_fp_avant_detection():
    good = ex.Attempt(1, 1, valid=True, pos_detected=1, pos_total=2, neg_flagged=0)
    wide = ex.Attempt(1, 2, valid=True, pos_detected=2, pos_total=2, neg_flagged=5)
    bad = ex.Attempt(1, 3, valid=False)
    assert ex.score_key(good) > ex.score_key(wide) > ex.score_key(bad)


def test_seul_sans_retour(tmp_path):
    ev = evaluator_fake({"0x1010": (("X1",), ())})
    client = FakeLLM([rule("0x1010"), rule("0x1010")])
    runs = ex.run_seul(client, ctx(tmp_path), runs=2, evaluate_fn=ev)
    assert [len(r) for r in runs] == [1, 1]
    assert all("Retours du banc" not in p for p in client.prompts)


def test_describe_events():
    d = ex.describe_events(ctx(Path(".")).events["X1"])
    assert "0x1010" in d and "ntdll.dll" in d and "o.exe" not in d


def test_resume():
    a = ex.Attempt(1, 1, prompt_tokens=10, output_tokens=5, valid=True, pos_detected=2, pos_total=2, neg_flagged=0)
    s = ex.summarize_runs([[a]])
    assert s["succes_complets"] == 1 and s["jetons_entree"] == 10


def test_ambigus_comptes_pour_information_sans_effet_sur_le_score(tmp_path):
    c = ctx(tmp_path)
    c.amb_ids = ["A1", "A2"]
    def ev(path, ids):
        return {i: {"alertes": 1 if i in ("X1", "A1") else 0} for i in ids}
    a = ex.run_attempt(FakeLLM([rule("0x1010")]), c, 1, 1, "p", ev)
    assert a.amb_flagged == 1 and a.amb_total == 2
    assert "A1" not in " ".join(ex.build_feedback(a, c))
    assert ex.score_key(a) == ex.score_key(ex.Attempt(1, 1, valid=True, pos_detected=1, pos_total=2,
                                                       neg_flagged=0))
