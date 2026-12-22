# PurpleLoop Lite

**EN —** A small, reproducible test bench that measures whether an LLM (Gemini, free tier) can write
usable Sigma detection rules for a MITRE ATT&CK technique, and whether a correction loop improves
the result. Rules are validated with pySigma, evaluated with Chainsaw on public EVTX attack samples
and on a benign Sysmon corpus frozen by SHA-256, and compared in two modes: *LLM alone* and
*LLM with correction loop*. Applied here to **T1003.001** (LSASS memory credential dumping). A second technique,
**T1059.001** (PowerShell), was audited and closed without a score: too few confirmed samples.
Started jointly by Zakaria Karafi and Younnes Chamawi, then continued by Zakaria Karafi alone from
5 December 2026 (EMSI). Small samples: findings, not statistics.

**FR —** Banc de mesure en ligne de commande : un LLM écrit une règle Sigma, elle est validée
(pySigma), testée avec Chainsaw sur des journaux d'attaque publics et sur un corpus bénin figé, puis
corrigée dans une boucle (5 itérations au plus). On compare « LLM seul » et « LLM avec boucle ».
Technique mesurée : **T1003.001** ; T1059.001 (PowerShell) a été étudiée, sans score.

## Auteurs

Projet initié conjointement par Zakaria Karafi et Younnes Chamawi, puis poursuivi individuellement par Zakaria Karafi à partir du 5 décembre 2026.

- **Phase commune** : du 12 novembre au 4 décembre 2026. Conception initiale, cahier des charges, recherches documentaires et premiers essais avec Gemini, menés par les deux auteurs. Mise en œuvre technique par Zakaria Karafi.
- **Phase individuelle** : à partir du 5 décembre 2026, poursuivie par Zakaria Karafi. Suite du développement, expériences finales, tests, étude de T1059.001 et publication.

EMSI, encadrant : M. Hmimou, 2026-2027.

## Principe

```mermaid
flowchart LR
    subgraph IN["Entrées figées"]
        A["Journaux d'attaque<br/>EVTX publics, X001…"]
        T["Technique<br/>techniques/*.yaml"]
        B["Corpus bénin<br/>Sysmon, SHA-256"]
    end
    subgraph PL["purpleloop"]
        D["1. Données<br/>prepare, loader"]
        G["2. Génération<br/>prompts, llm, validator"]
        E["3. Évaluation<br/>evaluator, benign"]
        X["4. Expérience<br/>seul, boucle"]
        R["5. Rapports<br/>results, figures, budget, replay"]
    end
    GEM["API Gemini<br/>texte seulement"]
    CS["Chainsaw 2.18.0"]
    A --> D
    T --> D
    B --> E
    D --> G --> E --> X --> R
    G <--> GEM
    E <--> CS
    X -.->|"règles déclarées, une seule évaluation"| TEST["Test verrouillé<br/>4 attaques + bénin test"]
```

## Démonstration web

[`docs/index.html`](docs/index.html) est une page autonome : pas de serveur, pas de clé API, pas d'Internet (sauf les
liens vers GitHub). Elle **rejoue une exécution enregistrée**, étape par étape : le LLM écrit une règle, pySigma la
contrôle, Chainsaw la mesure, 69 fausses alertes apparaissent à l'itération 2, puis la règle est corrigée. Elle montre
aussi la comparaison des cinq essais par mode, l'étude de T1059.001 et les limites. Rien n'est exécuté en direct.

```powershell
# régénérer la page à partir de reports/ (sans réseau ni évaluation)
purpleloop site

# l'ouvrir localement
start docs\index.html
```

Navigation : bouton « Étape suivante » ou flèches gauche et droite du clavier. Tous les chiffres sont lus dans
`reports/` ; si un rapport obligatoire manque ou se contredit, la commande s'arrête avec un message et n'écrit rien.

**Publier sur GitHub Pages** (une seule fois) : dans le dépôt, *Settings*, *Pages*, *Source* : « Deploy from a
branch », branche `main`, dossier `/docs`, puis *Save*. La page est alors servie à l'adresse
`https://zkr-krf04.github.io/purpleloop-lite/`.

Fonctionnement détaillé, rôle de chaque fichier et principes de conception : [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

- **Séparation par famille d'outils** : dev = 6 fichiers d'attaque, test = 4 ; corpus bénin coupé dans le
  temps (dev 55 945 événements, test 106 290). Le test n'est jamais vu par la boucle.
- **Règles à évaluer déclarées avant l'ouverture du test** (`reports/regles_test_declarees.txt`).
- **Confidentialité** : l'offre gratuite de Gemini peut servir à améliorer les produits Google ; le banc
  n'envoie ni journaux bénins ni chemins de programmes, seulement des comptes et des masques `GrantedAccess`.

## Résultats (T1003.001, `gemini-3.1-flash-lite`, 5 essais par mode)

Seuil de faux positifs : 1 alerte pour 100 accès à LSASS, fixé avant le test. Détail : `results/resultats.md`.

![Alertes bénignes au test et détection, règle par règle](results/figure_resultats.png)

| | Règles sous le seuil FP au test | Détection au test | Détection au dev (règles sous le seuil) |
|---|---|---|---|
| LLM seul | 3 sur 5 | 3/4 | 4/6 |
| LLM avec boucle | 5 sur 5 | 3/4 | 6/6 |
| Référence SigmaHQ | 1 sur 1 | 0/4 | 0/6 |
| Référence adaptée (sans `SourceUser`) | 1 sur 1 | 3/4 | 3/6 |

**À budget de requêtes égal** (`purpleloop budget`, `results/comparaison_budget.md`) : garder la
meilleure de 2 règles « seul » (2,2 requêtes en moyenne pour la boucle) réduit les règles à faux positifs
(9 combinaisons sur 10 sous le seuil) mais n'atteint jamais 6/6 au dev avec 0 fausse alerte ; la boucle y
arrive 5 fois sur 5. Au test, toutes les méthodes détectent 3/4.

**Un exemple concret** (`purpleloop replay reports/runs/boucle_20261209_114644.json --run 1`) :
la boucle ajoute le masque `0x1010` avec `GrantedAccess|contains` ; 69 alertes bénignes apparaissent, toutes
sur `0x101000` (le modificateur `contains` fait correspondre `0x1010` à `0x101000`). À l'itération suivante,
elle passe à une comparaison exacte : 6/6 et 0 alerte. La règle SigmaHQ de référence utilise aussi `contains`
sur ce champ.

Lecture prudente :
- La boucle apporte la **fiabilité** (aucune règle à centaines d'alertes bénignes) et un meilleur résultat
  au dev ; elle ne détecte pas plus au test, ni mieux que la référence adaptée à la main.
- Les règles « seul » hors seuil acceptent `0x1000`, un accès courant de Windows et de logiciels ordinaires.
- Un fichier de test est raté par toutes les règles (cause non étudiée, pour ne pas ajuster sur le test).

## Deuxième technique : T1059.001 (PowerShell), non évaluée

**Étude de faisabilité au résultat négatif : aucun score n'est publié.** PowerShell apparaît dans 12 des
277 fichiers, mais sa présence ne prouve pas l'attaque. L'audit manuel confirme 7 fichiers et en laisse 5
indéterminés, pour un minimum de 8 confirmés fixé avant le balayage. Aucune règle n'a été générée ni évaluée.

- **Un label corrigé pendant l'audit** : X226, d'abord proposé comme confirmé, est devenu indéterminé.
  L'élévation de privilèges y est réalisée par PrintSpoofer avant l'exécution de PowerShell.
- **Limites** : un seul relecteur, et quatre fichiers sans audit complet (X006, X007, X243, X250) ; le total
  de 7 pourrait changer.

Critères, preuves et décision : [`docs/QUALIFICATION_T1059_001.md`](docs/QUALIFICATION_T1059_001.md).

## Limites

- 6 fichiers dev, 4 fichiers test, 5 essais par mode : constats, pas de test statistique.
- Corpus bénin d'**un seul poste** sur environ 12 jours ; « 0 fausse alerte » vaut pour ce poste.
- Les 263 fichiers « autres techniques » ont presque tous zéro événement 10 : ce contrôle est faible,
  le vrai contrôle est le corpus bénin.
- Le filtre par `SourceImage` (svchost, csrss, wininit) est contournable par un attaquant qui agit depuis
  ces processus.
- La référence adaptée a été écrite après le diagnostic sur les données du dev.
- Un seul modèle et une seule technique mesurés. Quelques noms (clés JSON, colonne du manifeste, titres de
  figure) restent propres à T1003.001 : voir `docs/ARCHITECTURE.md`, section 9.

## Arborescence

```
src/purpleloop/   paquet Python, commande `purpleloop`
  cli.py          point d'entrée : purpleloop <commande>
  technique.py    lecture de techniques/<id>.yaml
  loader.py       manifeste, découpage dev/test, inventaire des champs
  scan.py         balayage d'une technique, grille de qualification, faisabilité
  validator.py    contrôle des règles (pySigma, champs, valeurs)
  llm.py          seul module qui parle à l'API Gemini
  prompts.py      prompts, sans noms d'outils ni données bénignes
  evaluator.py    évaluation avec Chainsaw ; test verrouillé
  benign.py       corpus bénin figé (SHA-256), taux de faux positifs
  experiment.py   modes seul et boucle
  prepare.py      copies neutres des journaux d'attaque, empreintes vérifiées
  webpage.py      page de démonstration docs/index.html, générée depuis reports/
  results.py, figures.py, budget.py, replay.py, clean_paths.py   rapports (sans réseau ni évaluation)
techniques/       une technique = un fichier YAML (source de journaux, événements cibles, champs, fichiers)
tests/            124 tests pytest (faux LLM, aucune donnée requise)
pyproject.toml    métadonnées, dépendances, configuration ruff et pytest
rules/      références ; rules/generated/ (règles des expériences) ; rules/exploration/ (essais)
reports/    manifestes, découpage, inventaire, résultats par règle et par expérience
results/    resultats.md, resultats.csv, comparaison_budget.md, figure_resultats.png
docs/       index.html (démonstration web), ARCHITECTURE.md, JOURNAL.md (faits mesurés, corrections d'hypothèses), AVANCEMENT.md,
            QUALIFICATION_T1059_001.md (audit de la deuxième technique)
data/, tools/, .env, .venv : hors Git
```

## Installation (Windows, PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
python -m pytest
ruff check .
purpleloop --help
```

`pip install -e .` installe le projet en mode éditable : la commande `purpleloop` devient disponible et
utilise directement le code de `src/`.

Clé API : fichier `.env` à la racine avec `GEMINI_API_KEY=...` (ignoré par Git). Les tests n'ont besoin ni de
la clé, ni de Chainsaw, ni des données.

## Reproduire les données

Les versions exactes des sources et des outils sont figées dans `reports/sources.json`.

```powershell
# 1. Journaux d'attaque publics, au commit utilisé pour les résultats
git clone https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES data\EVTX-ATTACK-SAMPLES
git -C data\EVTX-ATTACK-SAMPLES checkout 4ceed2f4706daf601c212a8f91c113dd85349a2c

# 2. Copies à identifiant neutre (X001.evtx…), empreinte SHA-256 vérifiée pour chacune
purpleloop data prepare
purpleloop data check
```

Chainsaw 2.18.0 et son mapping Sigma vont dans `tools\chainsaw\` (non versionnés). Les copies neutres
existent parce que Windows Defender bloque les commandes qui citent certains noms de fichiers d'origine.
Le corpus bénin (`data\benign\`) vient d'un poste personnel et n'est pas publié : seules ses empreintes
sont dans `reports/benign_manifest.csv`. Les colonnes `Detections` et `Eid10Lsass` du manifeste viennent
du balayage initial des 277 fichiers (voir `docs/JOURNAL.md`).

## Commandes

```powershell
# vérifier les données
purpleloop data check

# contrôler la qualification de T1059.001 (affiche NON FAISABLE, code de sortie 1 : résultat attendu)
purpleloop data qualify --technique T1059.001

# rejouer une exécution enregistrée (sans API ni données)
purpleloop replay reports\runs\boucle_20261209_114644.json --run 1

# regénérer les tableaux et la figure à partir de reports/
purpleloop report
purpleloop figures
purpleloop budget

# évaluer une règle (dev) avec le bénin dev
purpleloop eval --rule rules\ref_T1003.yml --scope dev --benign

# expériences (dev uniquement ; appellent l'API)
purpleloop run --mode seul   --runs 5 --max-fp-per-100 1.0 --temperature 0.4
purpleloop run --mode boucle --runs 5 --max-iter 5 --max-requests 40 --max-fp-per-100 1.0 --temperature 0.4

# test : règles déclarées dans reports\regles_test_declarees.txt, évaluation unique
purpleloop eval --rule rules\generated\<regle>.yml --scope test --allow-test --benign

# aide de chaque commande
purpleloop <commande> --help
```

## Ajouter une technique

Tout ce qui est propre à une technique est décrit dans `techniques/<id>.yaml` : logsource Sigma, événement
Sysmon et filtre des événements cibles, champ dont les valeurs sont données au LLM, contexte, libellés et
fichiers. `techniques/T1003.001.yaml` sert de modèle commenté. Les commandes `data`, `eval` et `run` prennent
`--technique <id>` (défaut : `T1003.001`) :

```powershell
# 1. Présence de la technique et grille à remplir à la main
purpleloop data scan --technique <id>

# 2. Contrôle de la grille : s'arrêter ici si le résultat est NON FAISABLE
purpleloop data qualify --technique <id>

# 3. Seulement si la technique est faisable et son manifeste construit
purpleloop data split --technique <id>
purpleloop data inventory --technique <id>
purpleloop run --technique <id> --mode boucle --runs 5
```

T1059.001 s'est arrêtée à l'étape 2.

`retour_benin: comptes` interdit de renvoyer au LLM la moindre valeur issue du corpus bénin (seulement le
nombre d'alertes et le taux), ce qu'il faut pour un champ en texte libre comme une ligne de commande.
Des tests vérifient que le prompt, le retour de la boucle et l'inventaire de T1003.001 sont identiques à ceux
qui ont produit les résultats publiés.

## Éthique et usage

Les échantillons d'attaque sont des journaux publics (EVTX-ATTACK-SAMPLES) ; aucune attaque n'est exécutée
par le banc. Le LLM est confiné au texte : il reçoit du texte et renvoie du YAML validé avant tout usage.

## Licence

MIT (voir `LICENSE`). Les jeux de données et outils tiers gardent leur propre licence et ne sont pas redistribués.

## Sources

EVTX-ATTACK-SAMPLES (sbousseaden), SigmaHQ, Chainsaw (WithSecure), pySigma, Sysmon (Sysinternals).
