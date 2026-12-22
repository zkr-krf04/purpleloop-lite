import json
import re
import shutil

import pytest

from purpleloop import experiment as ex
from purpleloop import results, scan
from purpleloop import webpage as wp
from purpleloop.paths import ROOT

REPORTS = ROOT / "reports"
RAPPORT = json.loads((REPORTS / "runs" / wp.RUN).read_text(encoding="utf-8"))
TENTATIVES = [ex.Attempt(**a) for a in RAPPORT["essais"][0]]


def texte(html):
    """Texte visible, espaces normalises."""
    sans_code = re.sub(r"<(style|script)>.*?</\1>", " ", html, flags=re.S)
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", sans_code).replace("&#x27;", "'")).strip()


def mesures(html):
    """(attaques detectees, fausses alertes) des etapes Chainsaw, dans l'ordre."""
    return [(d, int(b)) for d, b in re.findall(r'<p class="chiffre">(\d+/\d+) .*?<p class="chiffre[^"]*">(\d+) ', html, flags=re.S)]


@pytest.fixture(scope="module")
def html():
    return wp.generer(REPORTS)


@pytest.fixture
def copie(tmp_path):
    """Copie modifiable de reports/."""
    return shutil.copytree(REPORTS, tmp_path / "reports")


def modifie(chemin, fonction):
    d = json.loads(chemin.read_text(encoding="utf-8"))
    fonction(d)
    chemin.write_text(json.dumps(d), encoding="utf-8")


def test_la_commande_ecrit_la_page(tmp_path, html):
    out = tmp_path / "index.html"
    assert wp.main(["--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8") == html and html.startswith("<!DOCTYPE html>")


def test_onze_etapes_trois_iterations(html):
    assert html.count('<section class="etape"') == 11 and "étape 11 sur 11" in html
    assert [e["type"] for e in wp.etapes(TENTATIVES)] == ["regle", "validation", "mesure", "retour"] * 2 + ["regle", "validation", "mesure"]
    assert "Rejeu d'une exécution réelle" in html and "rien n'est exécuté pendant l'affichage" in html


def test_iterations_conformes_au_rapport(html):
    assert mesures(html) == [(f"{a.pos_detected}/{a.pos_total}", a.ben_alertes) for a in TENTATIVES]
    assert mesures(html) == [("4/6", 0), ("6/6", 69), ("6/6", 0)]  # resultats publies
    assert html.count('class="rate"') == 2


def test_soixante_neuf_alertes_et_leur_cause(html):
    points = re.findall(r'<div class="points"[^>]*>(.*?)</div>', html)
    assert [p.count("<i>") for p in points] == [69]  # un carre par alerte mesuree
    vu = texte(html)
    assert "0x1010 se trouve aussi dans 0x101000" in vu
    assert "devient une comparaison exacte" in vu and "Filtre ajouté pour le programme wininit.exe" in vu


def test_comparaison_des_cinq_essais(html):
    rows = results.build(REPORTS)
    for mode, nom in (("seul", "LLM seul"), ("boucle", "LLM avec boucle")):
        ligne = re.search(rf'<th scope="row">{nom}</th>(.*?)</tr>', html, flags=re.S).group(1)
        assert [int(x) for x in re.findall(r"<td class=\"(?:trop)?\">(\d+)<small>", ligne)] == [
            r["test_benin_alertes"] for r in rows if r["mode"] == mode]
        assert ("3 sur 5" if mode == "seul" else "5 sur 5") in ligne and "3/4" in ligne
    assert "Cinq essais par mode\u00a0; chaque règle est évaluée une seule fois sur le jeu de test." in html


def test_t1059_sans_score(html):
    bloc = texte(html[html.index("<h2>PowerShell"):html.index("<h2>Limites")])
    assert "12 des 277 fichiers" in bloc and "NON FAISABLE en l'état" in bloc
    assert "Aucune règle n'a donc été générée ni évaluée" in bloc and "aucun score n'est publié" in bloc
    assert not re.search(r"%|précision|rappel|\bF1\b|\d+/\d+", bloc, flags=re.I)
    grille = scan.assess(scan.read_grid(REPORTS / "qualification_T1059_001.csv"))
    assert f"audit manuel {grille['confirmes']} " in bloc and f"indéterminés {grille['statuts']['indetermine']} " in bloc


def test_limites_et_conclusion(html):
    vu = texte(html)
    for attendu in ("échantillon est petit", "un seul poste", "Un seul modèle", "un seul relecteur", "quatre fichiers",
                    "ne pas confondre validité syntaxique et efficacité de détection"):
        assert attendu in vu


@pytest.mark.parametrize("nom", [f"runs/{wp.RUN}", "regles_test_declarees.txt", "ref_adaptee_benin_dev.json", "scan_T1059_001.json",
                                 "qualification_T1059_001.csv", "benign_manifest.csv", "eval_seul_20261209_111906_r1_i1_test.json"])
def test_rapport_manquant_echoue_clairement(copie, nom):
    (copie / nom).unlink()
    with pytest.raises(SystemExit, match=re.escape(nom)):
        wp.generer(copie)


def test_echec_n_ecrit_rien(tmp_path):
    with pytest.raises(SystemExit, match="essai 9 absent"):
        wp.main(["--run", "9", "--out", str(tmp_path / "x.html")])
    assert not (tmp_path / "x.html").exists()


def test_les_chiffres_suivent_les_rapports(copie):
    def change(d):
        d["essais"][0][1].update(ben_alertes=50, ben_per_100=round(5000 / 4631, 3), ben_masks={"0x101000": 50})
    modifie(copie / "runs" / wp.RUN, change)
    modifie(copie / "eval_seul_20261209_111906_r1_i1_test.json", lambda d: d["benin"].update(alertes=777))
    html = wp.generer(copie)
    assert mesures(html)[1] == ("6/6", 50) and "777<small>" in html
    assert not re.search(r"\b69\b", texte(html))


def test_mesure_incoherente_ou_absente_refusee(copie):
    chemin = copie / "runs" / wp.RUN
    modifie(chemin, lambda d: d["essais"][0][1].update(ben_alertes=70))  # ne correspond plus au taux enregistre
    with pytest.raises(SystemExit, match="ne donnent pas"):
        wp.generer(copie)
    modifie(chemin, lambda d: d["essais"][0][1].update(ben_alertes=None))
    with pytest.raises(SystemExit, match="mesure absente"):
        wp.generer(copie)


def test_aucun_resultat_code_en_dur():
    source = (ROOT / "src" / "purpleloop" / "webpage.py").read_text(encoding="utf-8")
    for valeur in ("649", "4631", "277", "0x1010", "0x101000", "1,49", "3/4", "4/6", "6/6", "3 sur", "5 sur"):
        assert valeur not in source


def test_page_hors_ligne_et_sans_donnee_privee(html):
    assert not re.search(r"<(img|link|iframe|script [^>]*src)|@import|url\(|fetch\(|XMLHttpRequest", html)
    assert "<style>" in html and "<script>" in html
    assert set(re.findall(r'(?:href|src)="(https?://[^/]+)', html)) == {"https://github.com"}  # liens a cliquer seulement
    prives = ["AIza", "GEMINI_API_KEY", "\\Users\\", "@gmail", "DESKTOP-", "zakaria_dev"]
    assert not [x for x in prives if x.lower() in html.lower()]


def test_page_publiee_a_jour(html):
    """docs/index.html doit etre regenere avec `purpleloop site` si une mesure ou un texte change."""
    assert (ROOT / "docs" / "index.html").read_text(encoding="utf-8") == html
