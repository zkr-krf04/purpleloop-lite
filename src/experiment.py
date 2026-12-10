"""experiment.py : experience "LLM seul" ou "LLM avec boucle de correction" sur le DEV.

  seul   : une seule tentative par essai, aucun retour.
  boucle : jusqu'a --max-iter tentatives ; le retour contient les erreurs de
           validation ou les resultats Chainsaw sur le DEV (jamais le test).

Ce module ne touche JAMAIS au jeu de test. La meilleure regle de chaque essai est
choisie sur le DEV ; l'evaluation finale se fait a part avec evaluator.py --allow-test.

Usage :
    python src/experiment.py --mode seul --runs 3
    python src/experiment.py --mode boucle --runs 3 --max-iter 5
"""
from __future__ import annotations

import argparse
import functools
import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import benign
import evaluator
import llm
import loader
import prompts
import validator

RUNS_DIR = loader.ROOT / "reports" / "runs"
RULES_DIR = loader.ROOT / "rules" / "generated"


@dataclass
class Context:
    inventory: dict
    events: dict           # id -> evenements LSASS du dev
    pos_ids: list
    neg_ids: list
    rules_dir: Path
    tag: str
    technique: dict = field(default_factory=lambda: prompts.TECHNIQUE_T1003_001)
    amb_ids: list = field(default_factory=list)  # information seulement, jamais dans le score
    benign_eval: object = None        # fonction chemin_de_regle -> resultat sur le corpus benin DEV
    fp_max_per_100: float = 1.0       # PROVISOIRE : a fixer apres les mesures de reference


@dataclass
class Attempt:
    run: int
    iteration: int
    prompt_tokens: int | None = None
    output_tokens: int | None = None
    seconds: float = 0.0
    raw: str = ""
    yaml: str = ""
    valid: bool = False
    errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    chainsaw_error: str | None = None
    pos_detected: int | None = None
    pos_total: int = 0
    missed: list = field(default_factory=list)
    neg_flagged: int | None = None
    neg_total: int = 0
    amb_flagged: int | None = None  # fichiers ambigus avec alerte (non etiquetes)
    amb_total: int = 0
    ben_alertes: int | None = None   # corpus benin DEV
    ben_per_100: float | None = None
    ben_per_10k: float | None = None
    ben_masks: dict = field(default_factory=dict)
    ben_ok: bool | None = None
    rule_file: str | None = None


def score_key(a: Attempt) -> tuple:
    """Sous le seuil de faux positifs d'abord, puis detection, puis moins de faux positifs."""
    usable = a.valid and a.chainsaw_error is None
    zero_fp = a.neg_flagged in (0, None) and a.ben_ok is not False
    return (usable, zero_fp, a.pos_detected or 0, -(a.ben_per_100 or 0.0), -(a.neg_flagged or 0))


def is_success(a: Attempt) -> bool:
    return (a.valid and a.chainsaw_error is None and a.pos_total > 0
            and a.pos_detected == a.pos_total and a.neg_flagged == 0 and a.ben_ok is not False)


def describe_events(events: list) -> str:
    access = sorted({str(e.get("GrantedAccess", "?")).lower() for e in events})
    mods = sorted({m for e in events for m in _dlls(e)})
    return f"GrantedAccess={', '.join(access) or '?'} ; modules CallTrace={', '.join(mods[:8]) or '?'}"


def _dlls(event: dict) -> list:
    out = []
    for frame in str(event.get("CallTrace", "")).split("|"):
        name = frame.rsplit("+", 1)[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
        if name.endswith(".dll"):
            out.append(name)
    return out


def build_feedback(a: Attempt, ctx: Context) -> list:
    lines = []
    if not a.valid:
        return [f"Validation : {e}" for e in a.errors] or ["Validation echouee"]
    if a.chainsaw_error:
        return [f"Chainsaw n'a pas pu utiliser la regle : {a.chainsaw_error}"]
    lines.append(f"Sur le jeu de developpement : {a.pos_detected}/{a.pos_total} fichiers d'attaque detectes.")
    for sid in a.missed:
        lines.append(f"Fichier {sid} non detecte ; ses acces LSASS : {describe_events(ctx.events.get(sid, []))}")
    if a.neg_flagged:
        lines.append(f"{a.neg_flagged}/{a.neg_total} fichiers d'autres techniques declenchent une alerte : "
                     "la regle est trop large (faux positifs).")
    if a.ben_alertes:
        masks = ", ".join(f"{k} ({v})" for k, v in a.ben_masks.items()) or "?"
        lines.append(f"{a.ben_alertes} alertes sur le corpus benin de developpement "
                     f"({a.ben_per_100} pour 100 acces a LSASS ; limite {ctx.fp_max_per_100}) ; "
                     f"masques GrantedAccess des evenements en alerte : {masks}. "
                     "Ce sont des evenements normaux : la regle est trop large pour eux.")
    if a.pos_detected == 0:
        lines.append("Aucune alerte : verifie les valeurs des champs et la condition.")
    lines += [f"Avertissement : {w}" for w in a.warnings]
    return lines


def run_attempt(client, ctx: Context, run: int, it: int, prompt: str, evaluate_fn) -> Attempt:
    reply = client.generate(prompts.SYSTEM, prompt)
    yaml_text = validator.extract_yaml(reply.text)
    v = validator.validate_rule(yaml_text, ctx.inventory)
    a = Attempt(run=run, iteration=it, prompt_tokens=reply.prompt_tokens,
                output_tokens=reply.output_tokens, seconds=reply.seconds,
                raw=reply.text, yaml=yaml_text, valid=v.ok, errors=v.errors,
                warnings=v.warnings, pos_total=len(ctx.pos_ids), neg_total=len(ctx.neg_ids),
                amb_total=len(ctx.amb_ids))
    if not v.ok:
        return a

    path = ctx.rules_dir / f"{ctx.tag}_r{run}_i{it}.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml_text + "\n", encoding="utf-8")
    a.rule_file = str(path.relative_to(loader.ROOT)) if path.is_relative_to(loader.ROOT) else str(path)

    pos = evaluate_fn(path, ctx.pos_ids)
    errs = [r["erreur"] for r in pos.values() if "erreur" in r]
    if errs:
        a.chainsaw_error = errs[0][:300]
        return a
    a.pos_detected = sum(1 for r in pos.values() if r["alertes"] > 0)
    a.missed = sorted(k for k, r in pos.items() if r["alertes"] == 0)
    if a.pos_detected > 0 and ctx.neg_ids:  # inutile de tester les negatifs d'une regle muette
        neg = evaluate_fn(path, ctx.neg_ids)
        n_err = [r["erreur"] for r in neg.values() if "erreur" in r]
        if n_err:
            a.chainsaw_error = n_err[0][:300]
            return a
        a.neg_flagged = sum(1 for r in neg.values() if r["alertes"] > 0)
    if a.pos_detected > 0 and ctx.benign_eval is not None:
        ben = ctx.benign_eval(path)
        if "erreur" in ben:
            a.chainsaw_error = str(ben["erreur"])[:300]
            return a
        a.ben_alertes = ben["alertes"]
        a.ben_per_100 = ben["pour_100_acces"]
        a.ben_per_10k = ben["pour_10000_evenements"]
        a.ben_masks = ben["masques_en_alerte"]
        a.ben_ok = (a.ben_per_100 or 0.0) <= ctx.fp_max_per_100
    if a.pos_detected > 0 and ctx.amb_ids:
        amb = evaluate_fn(path, ctx.amb_ids)
        if all("alertes" in r for r in amb.values()):
            a.amb_flagged = sum(1 for r in amb.values() if r["alertes"] > 0)
    return a


def run_seul(client, ctx, runs, evaluate_fn) -> list:
    task = prompts.build_task_prompt(ctx.technique, ctx.inventory)
    return [[run_attempt(client, ctx, r, 1, task, evaluate_fn)] for r in range(1, runs + 1)]


def run_boucle(client, ctx, runs, max_iter, evaluate_fn) -> list:
    task = prompts.build_task_prompt(ctx.technique, ctx.inventory)
    all_runs = []
    for r in range(1, runs + 1):
        attempts, prompt = [], task
        for it in range(1, max_iter + 1):
            a = run_attempt(client, ctx, r, it, prompt, evaluate_fn)
            attempts.append(a)
            if is_success(a):
                break
            prompt = prompts.build_feedback_prompt(task, a.yaml, build_feedback(a, ctx))
        all_runs.append(attempts)
    return all_runs


def best_of(attempts: list) -> Attempt:
    return max(attempts, key=score_key)


def load_dev_context(chainsaw: Path, with_negatives: bool, tag: str, mapping: Path | None = None,
                     with_benign: bool = False, fp_max: float = 1.0) -> Context:
    manifest = loader.load_manifest()
    split = json.loads(loader.SPLIT_FILE.read_text(encoding="utf-8"))
    pos_ids = list(split["dev"]["echantillons"])
    events = {sid: loader.lsass_access_events(loader.run_search(chainsaw, loader.NEUTRAL_DIR / f"{sid}.evtx"))
              for sid in pos_ids}
    neg_ids = [s.id for s in manifest if s.role == evaluator.ROLE_NEGATIF] if with_negatives else []
    amb_ids = [s.id for s in manifest if s.role == "ambigu_exclu"]
    benign_eval = None
    if with_benign:
        files = benign.load_benign("dev")  # le corpus benin de TEST n'est jamais charge ici
        benign_eval = lambda path: benign.evaluate_benign(path, files, chainsaw, mapping)  # noqa: E731
    return Context(inventory=loader.build_inventory(events), events=events, pos_ids=pos_ids,
                   neg_ids=neg_ids, rules_dir=RULES_DIR, tag=tag, amb_ids=amb_ids,
                   benign_eval=benign_eval, fp_max_per_100=fp_max)


def summarize_runs(all_runs: list) -> dict:
    bests = [best_of(r) for r in all_runs if r]
    flat = [a for r in all_runs for a in r]
    return {
        "essais": len(all_runs),
        "tentatives": len(flat),
        "regles_valides": sum(1 for a in flat if a.valid),
        "succes_complets": sum(1 for b in bests if is_success(b)),
        "meilleur_par_essai": [
            {"essai": b.run, "iteration": b.iteration, "valide": b.valid,
             "detectes": b.pos_detected, "sur": b.pos_total, "faux_positifs": b.neg_flagged,
             "ambigus_avec_alerte": b.amb_flagged, "ambigus_sur": b.amb_total,
             "benin_alertes": b.ben_alertes, "benin_pour_100_acces": b.ben_per_100,
             "benin_pour_10000_evenements": b.ben_per_10k, "benin_sous_le_seuil": b.ben_ok}
            for b in bests],
        "jetons_entree": sum(a.prompt_tokens or 0 for a in flat),
        "jetons_sortie": sum(a.output_tokens or 0 for a in flat),
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--mode", choices=["seul", "boucle"], required=True)
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--max-iter", type=int, default=5)
    p.add_argument("--max-requests", type=int, default=40)
    p.add_argument("--temperature", type=float, default=0.4)
    p.add_argument("--model", default=None)
    p.add_argument("--no-negatives", action="store_true")
    p.add_argument("--no-benign", action="store_true", help="ignore le corpus benin de dev")
    p.add_argument("--max-fp-per-100", type=float, default=1.0,
                   help="seuil PROVISOIRE d'alertes benignes pour 100 acces a LSASS")
    p.add_argument("--chainsaw", default=None)
    p.add_argument("--mapping", default=str(evaluator.DEFAULT_MAPPING))
    args = p.parse_args(argv)

    llm.load_dotenv_minimal(loader.ROOT / ".env")
    tag = f"{args.mode}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
    chainsaw = loader.find_chainsaw(args.chainsaw)
    ctx = load_dev_context(chainsaw, not args.no_negatives, tag, Path(args.mapping),
                           not args.no_benign, args.max_fp_per_100)
    evaluate_fn = functools.partial(evaluator.evaluate, chainsaw=chainsaw, mapping=Path(args.mapping))
    budget = llm.RequestBudget(args.max_requests)
    client = llm.GeminiClient(budget, model=args.model, temperature=args.temperature)

    all_runs, status = [], "ok"
    try:
        if args.mode == "seul":
            all_runs = run_seul(client, ctx, args.runs, evaluate_fn)
        else:
            all_runs = run_boucle(client, ctx, args.runs, args.max_iter, evaluate_fn)
    except llm.LLMError as exc:
        status = f"interrompu : {exc}"
        print(status, file=sys.stderr)

    summary = summarize_runs(all_runs) if all_runs else {}
    report = {
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": args.mode, "modele": client.model, "temperature": args.temperature,
        "essais_demandes": args.runs, "iterations_max": args.max_iter,
        "requetes_utilisees": budget.used, "statut": status,
        "dev": {"positifs": ctx.pos_ids, "negatifs": len(ctx.neg_ids)},
        "resume": summary,
        "essais": [[asdict(a) for a in r] for r in all_runs],
    }
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    out = RUNS_DIR / f"{tag}.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"mode={args.mode} modele={client.model} requetes={budget.used} statut={status}")
    for b in summary.get("meilleur_par_essai", []):
        print(f"  essai {b['essai']} (iteration {b['iteration']}) : valide={b['valide']} "
              f"detectes={b['detectes']}/{b['sur']} faux_positifs={b['faux_positifs']} "
              f"ambigus_avec_alerte={b['ambigus_avec_alerte']}/{b['ambigus_sur']} (information) "
              f"benin={b['benin_alertes']} alertes ({b['benin_pour_100_acces']} pour 100 acces)")
    print(f"Ecrit : {out}")
    return 0 if status == "ok" else 2


if __name__ == "__main__":
    sys.exit(main())
