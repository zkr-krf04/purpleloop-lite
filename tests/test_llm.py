import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from google.genai import errors

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import llm  # noqa: E402


class FakeModels:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def generate_content(self, *, model, contents, config=None):
        self.calls.append({"model": model, "contents": contents, "config": config})
        out = self.outcomes.pop(0)
        if isinstance(out, Exception):
            raise out
        return out


def reply(text="title: x", pin=10, pout=5):
    return SimpleNamespace(text=text, usage_metadata=SimpleNamespace(
        prompt_token_count=pin, candidates_token_count=pout))


def client(outcomes, max_requests=10, **kw):
    models = FakeModels(outcomes)
    sleeps = []
    c = llm.GeminiClient(llm.RequestBudget(max_requests), sdk_client=SimpleNamespace(models=models),
                         sleep=sleeps.append, **kw)
    return c, models, sleeps


def test_reponse_normale_et_configuration():
    c, models, _ = client([reply()], temperature=0.1)
    r = c.generate("sys", "prompt")
    assert r.text == "title: x" and r.prompt_tokens == 10 and r.output_tokens == 5
    call = models.calls[0]
    assert call["contents"] == "prompt" and call["model"] == llm.DEFAULT_MODEL
    assert call["config"].system_instruction == "sys" and call["config"].temperature == 0.1


def test_relance_sur_429_puis_succes():
    c, models, sleeps = client([errors.APIError(429, {"error": {"message": "quota"}}), reply()])
    assert c.generate("s", "p").text == "title: x"
    assert len(models.calls) == 2 and sleeps == [2.0]
    assert c.budget.used == 2  # chaque tentative compte


def test_abandon_apres_max_tentatives():
    e = errors.APIError(503, {"error": {"message": "indisponible"}})
    c, models, sleeps = client([e, e, e], max_attempts=3)
    with pytest.raises(llm.LLMError, match="3 tentatives"):
        c.generate("s", "p")
    assert sleeps == [2.0, 4.0]


def test_pas_de_relance_sur_erreur_client():
    c, models, _ = client([errors.APIError(403, {"error": {"message": "cle invalide"}}), reply()])
    with pytest.raises(llm.LLMError, match="403"):
        c.generate("s", "p")
    assert len(models.calls) == 1


def test_budget_epuise():
    c, _, _ = client([reply(), reply()], max_requests=1)
    c.generate("s", "p")
    with pytest.raises(llm.BudgetExceeded):
        c.generate("s", "p")


def test_reponse_vide():
    c, _, _ = client([reply(text="  ")])
    with pytest.raises(llm.LLMError, match="vide"):
        c.generate("s", "p")


def test_cle_absente_sans_fuite(monkeypatch):
    monkeypatch.delenv(llm.ENV_KEY, raising=False)
    with pytest.raises(llm.LLMError, match=llm.ENV_KEY):
        llm.GeminiClient(llm.RequestBudget(1))


def test_modele_depuis_environnement(monkeypatch):
    monkeypatch.setenv(llm.ENV_MODEL, "mon-modele")
    c, _, _ = client([reply()])
    assert c.model == "mon-modele"


def test_dotenv_minimal(tmp_path, monkeypatch):
    p = tmp_path / ".env"
    p.write_text('﻿# commentaire\nGEMINI_API_KEY="abc"\nAUTRE=1\n', encoding="utf-8")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("AUTRE", "garde")
    llm.load_dotenv_minimal(p)
    assert os.environ["GEMINI_API_KEY"] == "abc" and os.environ["AUTRE"] == "garde"


def test_budget_invalide():
    with pytest.raises(ValueError):
        llm.RequestBudget(0)


def test_timeout_reseau_est_reessaye():
    import llm

    class Boom(Exception):
        pass

    calls = {"n": 0}

    class Models:
        def generate_content(self, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise Boom("The read operation timed out")

            class R:
                text = "OK"
                usage_metadata = None

            return R()

    class SDK:
        models = Models()

    c = llm.GeminiClient(llm.RequestBudget(5), sdk_client=SDK(), sleep=lambda s: None)
    assert c.generate("s", "p").text == "OK"
    assert calls["n"] == 2
