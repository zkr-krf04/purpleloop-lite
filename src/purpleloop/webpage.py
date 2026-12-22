"""Genere docs/index.html : page de demonstration autonome (aucun reseau, aucune evaluation).

Tous les chiffres viennent de fichiers deja produits : reports/runs/<execution>.json pour le rejeu,
reports/ pour le tableau, la grille de qualification pour T1059.001. Rien n'est simule : si une mesure manque
ou contredit une phrase de la page, la commande s'arrete avec un message et n'ecrit rien. Aucun journal benin
n'est lu, seulement des comptes et des masques d'acces.

Usage : purpleloop site
"""
from __future__ import annotations

import argparse
import csv
import difflib
import json
from html import escape
from pathlib import Path

import yaml

from . import experiment as ex
from . import results, scan, technique
from .paths import ROOT

RUN = "boucle_20261209_114644.json"
DEPOT = "https://github.com/zkr-krf04/purpleloop-lite"
MOIS = ("janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
        "novembre", "décembre")
# Fichiers de T1059.001 sans audit complet : voir docs/QUALIFICATION_T1059_001.md, section 4
AUDIT_INCOMPLET = ("X006", "X007", "X243", "X250")
NOMBRES = {1: "un", 2: "deux", 3: "trois", 4: "quatre", 5: "cinq", 6: "six"}
NOEUDS = (("regle", "Gemini", "écrit la règle"), ("validation", "pySigma", "contrôle la règle"),
          ("mesure", "Chainsaw", "mesure la règle"), ("retour", "Retour", "explique l'erreur"))


class DonneeManquante(SystemExit):
    """Arret explicite : une donnee obligatoire est absente ou incoherente."""

    def __init__(self, message: str):
        super().__init__(f"Page non generee : {message}")


def exige(condition, message: str) -> None:
    if not condition:
        raise DonneeManquante(message)


def nombre(x, decimales: int = 0) -> str:
    return f"{x:,.{decimales}f}".replace(",", "\u202f").replace(".", ",")


def date_fr(iso: str) -> str:
    a, m, j = iso[:10].split("-")
    return f"{int(j)} {MOIS[int(m) - 1]} {a}"


def pluriel(n: int, mot: str) -> str:
    return f"{nombre(n)} {mot}{'s' if n > 1 else ''}"


def bloc_detection(texte: str) -> list:
    """Lignes du bloc detection, la partie de la regle qui decide des alertes."""
    lignes, garde = [], False
    for ligne in texte.splitlines():
        if ligne and not ligne.startswith(" "):
            garde = ligne.startswith("detection:")
        if garde:
            lignes.append(ligne)
    return lignes or texte.splitlines()


def lignes_regle(precedente: str, actuelle: str) -> list:
    """[(etat, ligne)] ; etat : '' inchangee, 'plus' ajoutee, 'moins' retiree."""
    cur = bloc_detection(actuelle)
    if not precedente:
        return [("", x) for x in cur]
    etats = {"  ": "", "+ ": "plus", "- ": "moins"}
    return [(etats[x[:2]], x[2:]) for x in difflib.ndiff(bloc_detection(precedente), cur) if x[:2] in etats]


def cause_masques(texte: str, masques: dict) -> list:
    """Masques benins expliques par une valeur de la regle utilisee avec |contains."""
    causes = []
    for bloc in (yaml.safe_load(texte).get("detection") or {}).values():
        for champ, valeurs in (bloc.items() if isinstance(bloc, dict) else ()):
            if not champ.startswith("GrantedAccess") or "|contains" not in champ:
                continue
            for v in valeurs if isinstance(valeurs, list) else [valeurs]:
                causes += [(str(v), m) for m in masques if str(v).lower() in m.lower() and str(v).lower() != m.lower()]
    return causes


def valeurs_detection(texte: str) -> dict:
    """champ sans modificateur -> valeurs citees dans le bloc detection."""
    out = {}
    for bloc in (yaml.safe_load(texte).get("detection") or {}).values():
        for champ, valeurs in (bloc.items() if isinstance(bloc, dict) else ()):
            out.setdefault(champ.split("|")[0], []).extend(map(str, valeurs if isinstance(valeurs, list) else [valeurs]))
    return out


def corrections(avant: ex.Attempt, apres: ex.Attempt) -> list:
    """Ce que la nouvelle version change, deduit des deux regles enregistrees."""
    v0, v1 = valeurs_detection(avant.yaml), valeurs_detection(apres.yaml)
    out = []
    causes = cause_masques(avant.yaml, avant.ben_masks)
    if causes and not cause_masques(apres.yaml, avant.ben_masks):
        v, m = (escape(x) for x in causes[0])
        out.append(f"La recherche partielle (<code>contains</code>) devient une comparaison exacte : <code>{v}</code> ne "
                   f"correspond plus à <code>{m}</code>.")
    for champ, modele in (("GrantedAccess", "Masque d'accès ajouté : {}."), ("SourceImage", "Filtre ajouté pour le programme {}.")):
        for v in v1.get(champ, []):
            if v not in v0.get(champ, []):
                court = v.rsplit("\\", 1)[-1]
                out.append(modele.format(f"<code>{escape(court)}</code>"))
    return out


def etapes(tentatives: list) -> list:
    """Suite des etapes reellement enregistrees : regle, validation, mesure, retour (sauf apres un succes)."""
    out, avant = [], None
    for a in tentatives:
        base = {"a": a, "avant": avant, "lignes": lignes_regle(avant.yaml if avant else "", a.yaml)}
        out += [{**base, "type": "regle"}, {**base, "type": "validation"}]
        if a.valid and not a.chainsaw_error:
            out.append({**base, "type": "mesure"})
        if a is not tentatives[-1]:
            out.append({**base, "type": "retour"})
        avant = a
    return out


def vue_regle(e: dict) -> str:
    signes = {"": " ", "plus": "+", "moins": "−"}
    noms = {"plus": "ajouté : ", "moins": "retiré : "}
    html = []
    for etat, ligne in e["lignes"]:
        lu = f'<span class="lu">{noms[etat]}</span>' if etat else ""
        nu = ligne.lstrip()
        texte = " " * (len(ligne) - len(nu)) + (f"<s>{escape(nu)}</s>" if etat == "moins" else escape(nu))
        html.append(f'<span class="l {etat}"><i aria-hidden="true">{signes[etat]}</i>{lu}{texte}</span>')
    chemin = str(e["a"].rule_file or "").replace("\\", "/")
    lien = f'<a href="{DEPOT}/blob/main/{escape(chemin)}">Règle complète</a>' if chemin else ""
    return (f'<div class="regle"><p class="titre-bloc">Règle Sigma, version {e["a"].iteration} {lien}</p>'
            f'<pre tabindex="0">{"".join(html)}</pre></div>')


def vue_mesure(a: ex.Attempt, positifs: list, acces: int, seuil: float) -> str:
    tuiles = "".join(
        f'<li class="{"rate" if i in a.missed else "vu"}"><b>{escape(i)}</b>{"raté" if i in a.missed else "détecté"}</li>'
        for i in positifs)
    points = f'<div class="points" aria-hidden="true">{"<i></i>" * a.ben_alertes}</div>' if a.ben_alertes else ""
    depasse = "au-dessus de" if a.ben_ok is False else "sous"
    masques = ", ".join(f"{escape(k)} ({v} fois)" for k, v in a.ben_masks.items())
    detail = f" Masque en cause : <code>{masques}</code>." if masques else ""
    return (
        f'<p class="titre-bloc">Attaques de développement</p><p class="chiffre">{a.pos_detected}/{a.pos_total} '
        f'<small>détectées</small></p><ul class="tuiles">{tuiles}</ul>'
        f'<p class="titre-bloc">Activité normale</p><p class="chiffre {"trop" if a.ben_ok is False else ""}">'
        f'{nombre(a.ben_alertes)} <small>{"fausses alertes" if a.ben_alertes > 1 else "fausse alerte"} sur {nombre(acces)} accès '
        f'normaux à LSASS</small></p>{points}'
        f'<p>{nombre(a.ben_per_100, 2)} pour 100 accès, {depasse} la limite de {nombre(seuil)}.{detail}</p>')


def retour(a: ex.Attempt, seuil: float) -> list:
    lignes = [f"{a.pos_detected}/{a.pos_total} fichiers d'attaque détectés."]
    if a.errors:
        lignes = [f"Règle refusée : {x}" for x in a.errors]
    if a.missed:
        lignes.append(f"Non détectés : {', '.join(a.missed)}, avec leurs masques d'accès.")
    if a.neg_flagged:
        lignes.append(f"{a.neg_flagged}/{a.neg_total} fichiers d'autres techniques en alerte.")
    if a.ben_alertes:
        masques = ", ".join(f"{k} ({v})" for k, v in a.ben_masks.items())
        lignes.append(f"{a.ben_alertes} alertes sur l'activité normale ({nombre(a.ben_per_100, 2)} pour 100 accès, "
                      f"limite {nombre(seuil)}). Masques : {masques}. La règle est trop large.")
    return lignes


def contenu(e: dict, positifs: list, acces: int, seuil: float) -> tuple:
    """(titre, panneau) d'une etape."""
    a = e["a"]
    if e["type"] == "regle":
        plus = sum(s == "plus" for s, _ in e["lignes"])
        moins = sum(s == "moins" for s, _ in e["lignes"])
        titre = "Le LLM écrit une première règle" if a.iteration == 1 else "Le LLM corrige sa règle"
        quoi = ("Gemini reçoit la description de la technique et des statistiques sur les attaques de développement. "
                "Il répond avec une règle Sigma." if a.iteration == 1 else
                f"Bloc de détection : {pluriel(plus, 'ligne ajoutée').replace('ligne ajoutées', 'lignes ajoutées')}, "
                f"{pluriel(moins, 'ligne retirée').replace('ligne retirées', 'lignes retirées')}.")
        liste = "".join(f"<li>{x}</li>" for x in corrections(e["avant"], a)) if e["avant"] else ""
        quoi = f"<p>{quoi}</p>" + (f'<ul class="message">{liste}</ul>' if liste else "")
        return titre, (f"{quoi}<dl><dt>Temps de réponse</dt><dd>{nombre(a.seconds, 1)} s</dd><dt>Jetons reçus</dt>"
                       f"<dd>{nombre(a.prompt_tokens)}</dd><dt>Jetons écrits</dt><dd>{nombre(a.output_tokens)}</dd></dl>")
    if e["type"] == "validation":
        if a.valid:
            avert = f"{pluriel(len(a.warnings), 'avertissement')}" if a.warnings else "aucun avertissement"
            return "La règle est valide", (
                f'<p class="chiffre">Acceptée</p><p>Aucune erreur, {avert}.</p><p>Le validateur vérifie la syntaxe avec '
                "pySigma, la source de journaux et l'existence des champs utilisés. Une règle valide n'est pas encore "
                "une bonne règle : il faut la mesurer.</p>")
        return "La règle est refusée", "<ul>" + "".join(f"<li>{escape(x)}</li>" for x in a.errors) + "</ul>"
    if e["type"] == "mesure":
        if ex.is_success(a):
            titre = f"{a.pos_detected}/{a.pos_total} attaques, {nombre(a.ben_alertes)} fausse alerte : la boucle s'arrête"
        elif a.ben_ok is False:
            titre = f"Toutes les attaques, mais {nombre(a.ben_alertes)} fausses alertes" if not a.missed else (
                f"{nombre(a.ben_alertes)} fausses alertes et {len(a.missed)} attaques ratées")
        else:
            titre = f"La règle rate {len(a.missed)} attaques sur {a.pos_total}"
        return titre, vue_mesure(a, positifs, acces, seuil)
    lignes = "".join(f"<li>{escape(x)}</li>" for x in retour(a, seuil))
    causes = "".join(
        f"<p><strong>Pourquoi ?</strong> La règle utilise <code>contains</code>, qui cherche un morceau de texte : "
        f"<code>{escape(v)}</code> se trouve aussi dans <code>{escape(m)}</code>, un accès normal.</p>"
        for v, m in cause_masques(a.yaml, a.ben_masks))
    return "Le LLM reçoit les résultats", (
        f'<p>Le banc renvoie au LLM ce qui ne va pas, puis lui demande une règle corrigée.</p><ul class="message">{lignes}'
        f'</ul>{causes}<p class="note">Résumé établi à partir des mesures enregistrées ; le texte exact du message '
        "n'est pas conservé dans le rapport.</p>")


def rejeu(tentatives: list, positifs: list, acces: int, seuil: float) -> str:
    suite = etapes(tentatives)
    html = []
    for n, e in enumerate(suite, 1):
        titre, panneau = contenu(e, positifs, acces, seuil)
        noeuds = "".join(
            f'<li class="{"actif" if t == e["type"] else ""}"{" aria-current=step" if t == e["type"] else ""}>'
            f"<b>{nom}</b><span>{role}</span></li>" for t, nom, role in NOEUDS)
        html.append(
            f'<section class="etape" aria-label="Étape {n} sur {len(suite)}"><ol class="noeuds">{noeuds}</ol>'
            f'<p class="tour">Itération {e["a"].iteration} sur {len(tentatives)}, étape {n} sur {len(suite)}</p>'
            f'<h3 tabindex="-1">{titre}</h3><div class="scene">{vue_regle(e)}<div class="panneau">{panneau}</div></div></section>')
    return "".join(html)


def tableau(rows: list) -> str:
    html = []
    for mode, nom in (("seul", "LLM seul"), ("boucle", "LLM avec boucle")):
        rs = [r for r in rows if r["mode"] == mode]
        ok = sum(bool(r["utilisable_test"]) for r in rs)
        cases = "".join(f'<td class="{"" if r["utilisable_test"] else "trop"}">{nombre(r["test_benin_alertes"])}'
                        f'<small>{"sous la limite" if r["utilisable_test"] else "trop"}</small></td>' for r in rs)
        det = ", ".join(sorted({r["test_detectes"] for r in rs}))
        html.append(f'<tr><th scope="row">{nom}</th>{cases}<td class="bilan">{ok} sur {len(rs)}</td><td class="bilan">{det}</td></tr>')
    n = len([r for r in rows if r["mode"] == "seul"])
    tetes = "".join(f'<th scope="col">Essai {i}</th>' for i in range(1, n + 1))
    return (f'<div class="defile" tabindex="0" role="region" aria-label="Résultats au test"><table><thead><tr><td></td>{tetes}'
            f'<th scope="col">Règles sous la limite</th><th scope="col">Attaques détectées</th></tr></thead>'
            f'<tbody>{"".join(html)}</tbody></table></div>')


CSS = """
:root{--papier:#f7f6fa;--carte:#fff;--encre:#221a33;--doux:#655d78;--trait:#dcd7e6;--violet:#6a2fb5;--violet-clair:#eee6fa;
--rouge:#b3261e;--rouge-clair:#fbe9e7;--bleu:#1f5fa8;--bleu-clair:#e5eef9;--mono:ui-monospace,"Cascadia Mono",Consolas,monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--papier);color:var(--encre);font:17px/1.55 "Segoe UI",system-ui,sans-serif}
main,header,footer{max-width:1120px;margin:auto;padding:0 24px}
header{padding-top:40px}
h1{font-size:clamp(30px,4.6vw,50px);line-height:1.08;letter-spacing:-.025em;margin:0 0 16px;max-width:19ch;text-wrap:balance}
h2{font-size:28px;line-height:1.2;letter-spacing:-.015em;margin:64px 0 12px;text-wrap:balance}
h3{font-size:clamp(22px,2.6vw,30px);line-height:1.2;letter-spacing:-.015em;margin:4px 0 20px;text-wrap:balance}
h3:focus{outline:none}
p{margin:0 0 12px}header p,main>p,main>ul{max-width:68ch}
a{color:var(--violet)}code,pre{font-family:var(--mono);font-size:.88em}
.projet{font-weight:600;color:var(--violet);margin-bottom:20px}
.rejeu{background:var(--carte);border:1px solid var(--trait);border-radius:14px;padding:24px;margin:20px 0}
.preuve{background:var(--violet-clair);border-radius:8px;padding:10px 14px;font-size:15px;margin-bottom:20px}
.noeuds{list-style:none;display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:0 0 22px;padding:0}
.noeuds li{border:1px solid var(--trait);border-radius:8px;padding:9px 12px;color:var(--doux);line-height:1.3}
.noeuds b,.noeuds span{display:block}.noeuds span{font-size:14px}
.noeuds .actif{background:var(--violet);border-color:var(--violet);color:#fff}
.tour{color:var(--doux);font-size:15px;margin:0}
.scene{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,1fr);gap:32px;align-items:start}
.titre-bloc{font-weight:600;font-size:15px;margin:0 0 8px}.titre-bloc a{font-weight:400;margin-left:10px}
pre{margin:0;padding:14px 0;background:var(--papier);border:1px solid var(--trait);border-radius:8px;overflow-x:auto;line-height:1.6}
.l{display:block;padding:0 14px;white-space:pre-wrap;overflow-wrap:anywhere;padding-left:32px;text-indent:-18px}
.l i{font-style:normal;display:inline-block;width:18px;text-indent:0;color:var(--doux)}
.plus{background:var(--violet-clair);box-shadow:inset 3px 0 var(--violet)}.moins{color:var(--doux);}.moins s{text-decoration:line-through}
.lu{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.chiffre{font-size:38px;line-height:1.1;font-weight:650;letter-spacing:-.02em;margin:0 0 12px}
.chiffre small{font-size:16px;font-weight:400;letter-spacing:0;color:var(--doux)}.chiffre.trop{color:var(--rouge)}
.tuiles{list-style:none;padding:0;margin:0 0 24px;display:grid;grid-template-columns:repeat(6,1fr);gap:6px}
.tuiles li{border-radius:6px;padding:7px 4px;text-align:center;font-size:13px;background:var(--bleu-clair);color:var(--bleu)}
.tuiles b{display:block;font-size:14px}
.tuiles .rate{background:var(--carte);color:var(--rouge);outline:1.5px dashed var(--rouge);outline-offset:-1.5px}
.points{display:flex;flex-wrap:wrap;gap:4px;margin:0 0 14px;max-width:390px}
.points i{width:12px;height:12px;border-radius:2px;background:var(--rouge)}
.message{background:var(--violet-clair);border-radius:8px;padding:14px 16px 14px 34px;margin:0 0 16px}
.note{font-size:14px;color:var(--doux)}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 20px;margin:0}dt{color:var(--doux)}
dd{margin:0;font-variant-numeric:tabular-nums}
.commandes{display:none;gap:10px;align-items:center;flex-wrap:wrap;margin-top:24px;padding-top:20px;border-top:1px solid var(--trait)}
.commandes{position:sticky;bottom:0;background:var(--carte);padding-bottom:12px}
.js .commandes{display:flex}.js .etape[hidden]{display:none}.etape+.etape{margin-top:48px}.js .etape{margin:0}
button{font:inherit;font-weight:600;border:1px solid var(--violet);border-radius:8px;padding:11px 20px;
  background:var(--carte);color:var(--violet);cursor:pointer}
button.principal{background:var(--violet);color:#fff}button:hover{box-shadow:0 0 0 3px var(--violet-clair)}
button[disabled]{opacity:.4;cursor:default;box-shadow:none}:focus-visible{outline:3px solid var(--violet);outline-offset:2px}
.aide{color:var(--doux);font-size:14px;margin:0 0 0 auto}
.defile{overflow-x:auto;margin:20px 0}table{border-collapse:collapse;width:100%;min-width:760px;background:var(--carte)}
th,td{border:1px solid var(--trait);padding:12px;text-align:center;font-variant-numeric:tabular-nums}
thead th{font-size:14px;font-weight:600}
tbody th{text-align:left}td{font-size:20px}td small{display:block;font-size:13px;color:var(--doux)}
td.trop{background:var(--rouge-clair);color:var(--rouge);font-weight:650}td.trop small{color:var(--rouge)}.bilan{font-weight:650}
.bilan-faisabilite{margin:18px 0;row-gap:8px}.bilan-faisabilite dd{font-weight:650}
.conclusion{font-size:21px;line-height:1.5;text-wrap:pretty}
footer{border-top:1px solid var(--trait);margin-top:64px;padding-top:20px;padding-bottom:40px;color:var(--doux);font-size:15px}
@media(min-width:801px){.js .scene{min-height:470px}}
@media(max-width:800px){.scene{grid-template-columns:minmax(0,1fr)}.rejeu{padding:16px}.noeuds span,.aide{display:none}
.noeuds li{padding:8px 4px;text-align:center;font-size:14px}.tuiles{grid-template-columns:repeat(3,1fr)}pre{font-size:13px}
.l{white-space:pre;min-width:max-content}.bilan-faisabilite{grid-template-columns:1fr;row-gap:0}
.bilan-faisabilite dd{margin-bottom:10px}
.panneau{order:-1}.commandes{flex-wrap:nowrap;gap:8px;padding-top:12px}button{font-size:15px;padding:11px 12px}.principal{flex:1}}
@media(max-width:360px){button{font-size:13px;padding:10px 8px}.noeuds{gap:4px}.noeuds li{font-size:12px;padding:8px 2px}}
@media(prefers-reduced-motion:no-preference){.js .etape:not([hidden]) .points i{animation:pop .2s both;animation-delay:calc(var(--n)*9ms)}
@keyframes pop{from{opacity:0;transform:scale(.3)}}}
"""

JS = """
document.documentElement.classList.add('js');
const etapes=[...document.querySelectorAll('.etape')],prec=document.getElementById('prec'),suiv=document.getElementById('suiv');
document.querySelectorAll('.points').forEach(p=>[...p.children].forEach((c,n)=>c.style.setProperty('--n',n)));
let i=0;
function montre(n,focus){
  i=Math.max(0,Math.min(etapes.length-1,n));
  etapes.forEach((e,k)=>{e.hidden=k!==i});
  prec.disabled=i===0;
  suiv.textContent=i===etapes.length-1?'Recommencer':'Étape suivante';
  if(focus)etapes[i].querySelector('h3').focus({preventScroll:true});
}
const avance=()=>montre(i===etapes.length-1?0:i+1,true);
suiv.addEventListener('click',avance);
prec.addEventListener('click',()=>montre(i-1,true));
document.addEventListener('keydown',e=>{
  if(e.altKey||e.ctrlKey||e.metaKey||e.target.closest('pre,.defile'))return;
  if(e.key==='ArrowRight'&&i<etapes.length-1)montre(i+1,true);
  if(e.key==='ArrowLeft'&&i>0)montre(i-1,true);
});
montre(0,false);
"""


def page(rapport: dict, rows: list, acces: int, grille: dict, balayage: dict, essai: int = 1) -> str:
    essais = [r for r in rapport["essais"] if r]
    exige(1 <= essai <= len(essais), f"essai {essai} absent (1 a {len(essais)})")
    tentatives = [ex.Attempt(**a) for a in essais[essai - 1]]
    positifs, seuil = rapport["dev"]["positifs"], results.FP_MAX
    controle(tentatives, rows, acces, grille)
    par_mode = {m: [r for r in rows if r["mode"] == m] for m in ("seul", "boucle")}
    ok = {m: f"{sum(bool(r['utilisable_test']) for r in rs)} sur {len(rs)}" for m, rs in par_mode.items()}
    detecte = {m: sorted({r["test_detectes"] for r in rs}) for m, rs in par_mode.items()}
    exige(detecte["seul"] == detecte["boucle"] and len(detecte["seul"]) == 1,
          "la detection au test differe selon les regles, alors que le texte de la page la dit identique")
    det = detecte["seul"][0].replace("/", " sur ")
    indetermines = grille["statuts"].get("indetermine", 0)
    presence = balayage["attaques"]
    corps = f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PurpleLoop Lite : un LLM peut-il écrire une règle de détection fiable ?</title>
<meta name="description" content="Rejeu d'une vraie exécution : un LLM écrit une règle Sigma, la mesure, puis la corrige.">
<style>{CSS}</style></head><body>
<header><p class="projet">PurpleLoop Lite</p>
<h1>Un LLM peut-il écrire une règle de détection fiable ?</h1>
<p>Oui, plus souvent quand on lui montre ses erreurs. Avec une boucle de correction, {ok["boucle"]} de ses règles restent sous la
limite de fausses alertes ; sans elle, {ok["seul"]}. La boucle ne détecte pas plus d'attaques au test : {det} dans les deux cas.</p>
<p>L'attaque étudiée est le vol d'identifiants dans la mémoire de Windows (LSASS, MITRE ATT&amp;CK T1003.001).</p></header>
<main>
<h2 id="rejeu">Suivre la boucle, étape par étape</h2>
<div class="rejeu"><p class="preuve"><strong>Rejeu d'une exécution réelle.</strong> Essai {essai}, enregistré le
{date_fr(rapport["date"])} avec {escape(rapport["modele"])}. Les règles et les chiffres viennent du
<a href="{DEPOT}/blob/main/reports/runs/{RUN}">rapport enregistré</a> ; rien n'est exécuté pendant l'affichage.</p>
{rejeu(tentatives, positifs, acces, seuil)}
<div class="commandes"><button type="button" id="prec">Étape précédente</button>
<button type="button" id="suiv" class="principal">Étape suivante</button><p class="aide">Flèches gauche et droite du clavier</p></div></div>
<h2>{NOMBRES[len(par_mode["seul"])].capitalize()} essais par mode ; chaque règle est évaluée une seule fois sur le jeu de test.</h2>
<p>Chaque case donne le nombre de fausses alertes d'une règle sur une activité normale jamais vue pendant la mise au point.
Limite : {nombre(seuil)} alerte pour 100 accès à LSASS, fixée avant le test.</p>
{tableau(rows)}
<p>Les règles étaient déclarées avant l'ouverture du test. La boucle apporte ici de la fiabilité, pas une meilleure détection :
les deux modes détectent {det.replace(' sur', ' attaques sur')}.</p>
<h2>PowerShell (T1059.001) : une étude de faisabilité, sans score</h2>
<p>Avant d'évaluer une deuxième technique, il fallait vérifier que les données suffisaient. PowerShell est lancé dans
{presence["fichiers_presence"]} des {presence["fichiers_balayes"]} fichiers balayés, mais sa présence ne prouve pas l'attaque.</p>
<dl class="bilan-faisabilite"><dt>Fichiers confirmés par l'audit manuel</dt><dd>{grille["confirmes"]}</dd>
<dt>Fichiers indéterminés</dt><dd>{indetermines}</dd><dt>Minimum fixé avant le balayage</dt><dd>{scan.MIN_CONFIRMES} confirmés</dd>
<dt>Résultat</dt><dd>NON FAISABLE en l'état</dd></dl>
<p>Aucune règle n'a donc été générée ni évaluée pour cette technique, et aucun score n'est publié.
<a href="{DEPOT}/blob/main/docs/QUALIFICATION_T1059_001.md">Lire l'audit, ses preuves et ses limites</a></p>
<h2>Limites</h2>
<ul><li>L'échantillon est petit : {len(positifs)} fichiers d'attaque pour la mise au point,
{det.split()[-1]} pour le test, {len(par_mode["boucle"])} essais par mode. Ce sont des constats, pas des statistiques.</li>
<li>L'activité normale vient d'un seul poste.</li>
<li>Un seul modèle a été évalué, {escape(rapport["modele"])}, sur une seule technique.</li>
<li>L'audit de T1059.001 a été fait par un seul relecteur.</li>
<li>Pour cette technique, {NOMBRES[len(AUDIT_INCOMPLET)]} fichiers n'ont pas été audités
intégralement ({", ".join(AUDIT_INCOMPLET)}).</li></ul>
<h2>Conclusion</h2>
<p class="conclusion">Cette expérience montre que la boucle de correction peut améliorer la fiabilité des règles générées par un LLM, à
condition de mesurer systématiquement les faux positifs et de ne pas confondre validité syntaxique et efficacité de détection.</p>
</main>
<footer><p>Projet initié conjointement par Zakaria Karafi et Younnes Chamawi, puis poursuivi individuellement par Zakaria Karafi
à partir du 5 décembre 2026.</p>
<ul><li>Phase commune : du 12 novembre au 4 décembre 2026. Conception initiale, cahier des charges, recherches documentaires
et premiers essais avec Gemini, menés par les deux auteurs. Mise en œuvre technique par Zakaria Karafi.</li>
<li>Phase individuelle : à partir du 5 décembre 2026, poursuivie par Zakaria Karafi. Suite du développement, expériences
finales, tests, étude de T1059.001 et publication.</li></ul>
<p>EMSI, 2026. <a href="{DEPOT}">Code, mesures et tests</a>.
Journaux d'attaque : <a href="https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES">EVTX-ATTACK-SAMPLES</a>.</p></footer>
"""
    tete, texte = corps.split("<body>", 1)
    for signe in ";:?":  # espace insecable avant la ponctuation double
        texte = texte.replace(f" {signe}", f"\u00a0{signe}")
    return f"{tete}<body>{texte}<script>{JS}</script></body></html>\n"


def controle(tentatives: list, rows: list, acces: int, grille: dict) -> None:
    """Refuse de generer une page dont une phrase serait contredite par les rapports."""
    exige(tentatives, "l'essai a rejouer ne contient aucune tentative")
    for a in tentatives:
        ou = f"iteration {a.iteration} du rejeu"
        exige(a.yaml, f"{ou} : regle absente")
        if a.valid and not a.chainsaw_error:
            exige(None not in (a.pos_detected, a.pos_total, a.ben_alertes, a.ben_per_100, a.ben_ok), f"{ou} : mesure absente")
            exige(a.pos_total - a.pos_detected == len(a.missed), f"{ou} : fichiers rates incoherents avec le nombre detecte")
            exige(abs(100 * a.ben_alertes / acces - a.ben_per_100) < 0.01,
                  f"{ou} : {a.ben_alertes} alertes sur {acces} acces ne donnent pas {a.ben_per_100} pour 100")
    exige(ex.is_success(tentatives[-1]), "le dernier essai du rejeu n'est pas un succes")
    for r in rows:
        exige(r["mode"] == "reference" or (r.get("test_detectes") and r.get("test_benin_alertes") is not None),
              f"resultat au test absent pour la regle {r['regle']} (reports/eval_{r['regle']}_test.json)")
    n = {m: sum(r["mode"] == m for r in rows) for m in ("seul", "boucle")}
    exige(n["seul"] == n["boucle"] and n["seul"] in NOMBRES, f"nombre d'essais different selon le mode : {n}")
    exige(not grille["problemes"], f"grille de T1059.001 incomplete : {grille['problemes']}")
    exige(not grille["faisable"], "T1059.001 est devenue faisable : la section de la page doit etre reecrite")


def acces_dev(reports: Path) -> int:
    """Nombre d'acces normaux du corpus benin dev, tel que publie par l'evaluation de reference."""
    return lire(reports, "ref_adaptee_benin_dev.json")["benin"]["acces_lsass"]


def lire(reports: Path, nom: str):
    chemin = reports / nom
    exige(chemin.is_file(), f"rapport obligatoire absent : reports/{nom}")
    if chemin.suffix != ".json":
        return chemin
    try:
        return json.loads(chemin.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise DonneeManquante(f"rapport illisible : reports/{nom} ({exc})") from exc


def generer(reports: Path, essai: int = 1) -> str:
    """Page complete a partir d'un dossier reports/."""
    slug = technique.load("T1059.001").slug
    lire(reports, "regles_test_declarees.txt")
    grille = scan.read_grid(lire(reports, f"qualification_{slug}.csv"))
    statuts = {r["Id"]: r["Statut"] for r in grille}
    exige(all(statuts.get(i) == "indetermine" for i in AUDIT_INCOMPLET),
          "un fichier sans audit complet n'est plus indetermine : mettre a jour AUDIT_INCOMPLET")
    with open(lire(reports, "benign_manifest.csv"), encoding="utf-8-sig", newline="") as fh:
        postes = {r["Machine"] for r in csv.DictReader(fh)}
    exige(len(postes) == 1, f"le corpus benin vient de {len(postes)} postes, la page en annonce un seul")
    try:
        return page(lire(reports, f"runs/{RUN}"), results.build(reports), acces_dev(reports), scan.assess(grille),
                    lire(reports, f"scan_{slug}.json"), essai)
    except (KeyError, TypeError) as exc:
        raise DonneeManquante(f"champ absent ou inattendu dans un rapport ({exc!r})") from exc


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--run", type=int, default=1, help="numero de l'essai a rejouer (defaut : 1)")
    p.add_argument("--out", type=Path, default=ROOT / "docs" / "index.html")
    args = p.parse_args(argv)
    html = generer(ROOT / "reports", args.run)
    args.out.write_text(html, encoding="utf-8", newline="\n")
    print(f"Ecrit : {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
