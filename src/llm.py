"""llm.py : client Gemini mince, borne et sans effet de bord.

Le LLM est confine : il recoit du texte et renvoie du texte. Aucun outil, aucune
execution. Garde-fous :
  - cle d'API lue dans l'environnement (ou .env, ignore par Git), jamais affichee ;
  - budget de requetes par execution (chaque tentative HTTP compte) ;
  - relances limitees avec attente croissante, seulement pour 429 et 5xx ;
  - delai maximal par requete.

ATTENTION confidentialite : sur l'offre gratuite, Google indique que les contenus
envoyes peuvent servir a ameliorer ses produits. N'envoyer ici que des donnees
publiques (echantillons EVTX publics, inventaire du dev). Ne JAMAIS envoyer les
journaux benins personnels.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MODEL = "gemini-3.1-flash-lite"  # a confirmer dans AI Studio pour votre projet
ENV_KEY = "GEMINI_API_KEY"
ENV_MODEL = "GEMINI_MODEL"


class LLMError(RuntimeError):
    """Erreur du client LLM (le message ne contient jamais la cle)."""


class BudgetExceeded(LLMError):
    """Le nombre maximal de requetes de l'execution est atteint."""


class RequestBudget:
    def __init__(self, max_requests: int):
        if max_requests < 1:
            raise ValueError("max_requests doit etre >= 1")
        self.max_requests = max_requests
        self.used = 0

    def consume(self) -> None:
        if self.used >= self.max_requests:
            raise BudgetExceeded(f"Budget de {self.max_requests} requetes atteint")
        self.used += 1


@dataclass(frozen=True)
class LLMReply:
    text: str
    model: str
    prompt_tokens: int | None
    output_tokens: int | None
    seconds: float


def load_dotenv_minimal(path: Path) -> None:
    """Charge KEY=VALUE depuis un .env sans ecraser l'environnement existant."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


class GeminiClient:
    def __init__(
        self,
        budget: RequestBudget,
        model: str | None = None,
        temperature: float = 0.2,
        max_output_tokens: int = 2048,
        timeout_s: int = 120,
        max_attempts: int = 3,
        backoff_s: float = 2.0,
        sdk_client=None,
        sleep=time.sleep,
    ):
        self.budget = budget
        self.model = model or os.environ.get(ENV_MODEL) or DEFAULT_MODEL
        self.temperature = temperature
        self.max_output_tokens = max_output_tokens
        self.timeout_s = timeout_s
        self.max_attempts = max_attempts
        self.backoff_s = backoff_s
        self._sleep = sleep
        self._client = sdk_client if sdk_client is not None else self._make_client()

    @staticmethod
    def _make_client():
        key = os.environ.get(ENV_KEY)
        if not key:
            raise LLMError(f"Variable d'environnement {ENV_KEY} absente (voir .env ou $env:{ENV_KEY})")
        from google import genai  # import tardif : les tests n'en ont pas besoin

        return genai.Client(api_key=key)

    def _config(self, system: str):
        from google.genai import types

        return types.GenerateContentConfig(
            system_instruction=system,
            temperature=self.temperature,
            max_output_tokens=self.max_output_tokens,
            http_options=types.HttpOptions(timeout=self.timeout_s * 1000),
        )

    @staticmethod
    def _retryable(exc: Exception) -> bool:
        code = getattr(exc, "code", None)
        if isinstance(code, int):
            return code == 429 or code >= 500
        # delai depasse ou coupure reseau : panne passagere, on reessaie
        name = exc.__class__.__name__
        return (isinstance(exc, (TimeoutError, ConnectionError))
                or "timed out" in str(exc).lower()
                or name in ("ReadTimeout", "ConnectTimeout", "TimeoutException", "ConnectError"))

    def generate(self, system: str, prompt: str) -> LLMReply:
        config = self._config(system)
        last = None
        for attempt in range(1, self.max_attempts + 1):
            self.budget.consume()
            start = time.monotonic()
            try:
                resp = self._client.models.generate_content(
                    model=self.model, contents=prompt, config=config
                )
            except Exception as exc:  # noqa: BLE001 - classe plus bas, jamais la cle
                if not self._retryable(exc):
                    raise LLMError(f"Appel refuse ({getattr(exc, 'code', '?')}) : {str(exc)[:200]}") from None
                last = exc
                if attempt < self.max_attempts:
                    self._sleep(self.backoff_s * 2 ** (attempt - 1))
                continue
            text = getattr(resp, "text", None)
            if not text or not text.strip():
                raise LLMError("Reponse vide ou bloquee par le service")
            usage = getattr(resp, "usage_metadata", None)
            return LLMReply(
                text=text,
                model=self.model,
                prompt_tokens=getattr(usage, "prompt_token_count", None),
                output_tokens=getattr(usage, "candidates_token_count", None),
                seconds=round(time.monotonic() - start, 3),
            )
        raise LLMError(
            f"Echec apres {self.max_attempts} tentatives (code {getattr(last, 'code', '?')}) : "
            "quota ou service indisponible"
        )
