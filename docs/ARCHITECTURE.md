# PurpleLoop Lite : fonctionnement et architecture

Ce document explique comment le banc fonctionne de bout en bout, le rôle de chaque dossier et de chaque
fichier, et les règles de conception qui traversent le code. Il décrit l'état du dépôt au 22 décembre 2026
(version 0.2.0 ; technique mesurée : T1003.001 ; T1059.001 étudiée et close sans score).

## 1. Le projet en une minute

PurpleLoop Lite répond à une question précise : **un LLM peut-il écrire une règle de détection Sigma
utilisable, et une boucle de correction l'aide-t-elle ?**

Pour y répondre honnêtement, le banc fait trois choses :

1. il **fige les données** : des journaux d'attaque publics, un corpus de journaux normaux et la description
   de la technique, chacun vérifiable par empreinte SHA-256 ;
2. il **fait écrire des règles** à Gemini, les valide, puis les mesure avec Chainsaw sur ces données, en
   deux modes : « LLM seul » (une génération) et « LLM avec boucle » (jusqu'à 5 corrections) ;
3. il **juge une seule fois** sur un jeu de test jamais vu, avec des règles déclarées à l'avance.

Le résultat n'est pas une règle à déployer : c'est une **mesure reproductible**, avec ses limites.

## 2. Vue d'ensemble de l'architecture

```mermaid
flowchart LR
    subgraph IN["Entrées figées"]
        A["Journaux d'attaque<br/>EVTX publics, X001…"]
        T["Technique<br/>techniques/*.yaml"]
        B["Corpus bénin<br/>Sysmon, SHA-256"]
    end
    subgraph PL["Paquet purpleloop (commande unique)"]
        D["1. Données<br/>prepare, loader"]
        G["2. Génération<br/>prompts, llm, validator"]
        E["3. Évaluation<br/>evaluator, benign"]
        X["4. Expérience<br/>experiment"]
        R["5. Rapports<br/>results, figures, budget, replay, webpage"]
    end
    subgraph EXT["Services externes"]
        GEM["API Gemini<br/>texte seulement"]
        CS["Chainsaw 2.18.0"]
    end
    subgraph OUT["Sorties versionnées"]
        RG["rules/generated/<br/>règles Sigma"]
        RP["reports/<br/>mesures JSON"]
        RS["results/<br/>tableaux, figure"]
    end
    A --> D
    T --> D
    T --> G
    B --> E
    D --> G --> E --> X --> R
    G <--> GEM
    E <--> CS
    X --> RG
    X --> RP
    E --> RP
    RP --> R --> RS
```

Le code est organisé en **cinq étapes**, chacune portée par un ou plusieurs modules du paquet `purpleloop`.
Deux services externes seulement sont appelés : l'API Gemini (par un seul module, `llm.py`) et
Chainsaw (par `evaluator.py`, `loader.py` et `benign.py`). Tout ce qui est produit est écrit dans
`rules/`, `reports/` et `results/`, qui sont versionnés : chaque chiffre publié peut être retrouvé et
régénéré.

## 3. Le déroulement complet, étape par étape

Chaque étape correspond à une commande. Les étapes 0 à 4 se font une fois par technique (2a et 2b seulement
pour une nouvelle technique), les étapes 5 et 6
plusieurs fois, l'étape 7 une seule fois, l'étape 8 autant de fois qu'on veut.

| Étape | Commande | Ce qui se passe | Lit | Écrit |
|---|---|---|---|---|
| 0. Sources | `git clone` puis `git checkout <commit>` | On récupère EVTX-ATTACK-SAMPLES au commit figé dans `reports/sources.json` | – | `data/EVTX-ATTACK-SAMPLES/` |
| 1. Copies neutres | `purpleloop data prepare` | Chaque fichier du manifeste est copié sous un identifiant neutre (`X001.evtx`…) après contrôle de son empreinte. Un fichier non conforme n'est jamais copié | `reports/manifest_all.csv`, `reports/sources.json` | `data/neutral_all/` |
| 2. Contrôle | `purpleloop data check` | Vérifie que les 277 copies sont présentes et intactes | manifeste | – |
| 2a. Balayage | `purpleloop data scan --technique <id>` | Compte les événements cibles dans chaque fichier d'attaque et dans le bénin du dev, puis crée une grille à remplir à la main. Une grille existante n'est jamais écrasée | manifeste, `data/neutral_all/`, corpus bénin dev | `reports/scan_<id>.json`, `reports/qualification_<id>.csv` |
| 2b. Qualification | `purpleloop data qualify --technique <id>` | Contrôle la grille remplie et les critères de faisabilité. `NON FAISABLE` (code de sortie 1) arrête le travail sur la technique | grille | – |
| 3. Découpage | `purpleloop data split` | Sépare les fichiers d'attaque en dev et test **par famille d'outils**, graine fixe 42 | manifeste | `reports/split_T1003_001.json` |
| 4. Inventaire | `purpleloop data inventory` | Relève, sur le **dev seulement**, les champs présents, les valeurs du champ clé et le contexte | split, `data/neutral_all/` via Chainsaw | `reports/inventaire_champs_dev.json` |
| 5. Mesure d'une règle | `purpleloop eval --rule … --scope dev --benign` | Chainsaw applique la règle aux attaques du dev, éventuellement aux 263 autres fichiers et au corpus bénin du dev | split, règle, corpus | `reports/eval_<regle>_dev.json` |
| 6. Expériences | `purpleloop run --mode seul` puis `--mode boucle` | Génération par Gemini, validation, mesure sur le dev, correction éventuelle (section 4) | inventaire, split, corpus bénin dev | `rules/generated/`, `reports/runs/` |
| 7. Verdict | `purpleloop eval --scope test --allow-test --benign` | Les règles déclarées dans `reports/regles_test_declarees.txt` sont évaluées **une seule fois** sur le test | règles déclarées, test | `reports/eval_<regle>_test.json` |
| 8. Rapports | `purpleloop report`, `figures`, `budget`, `replay`, `site` | Tableaux, figure, comparaison à budget égal, rejeu d'une exécution, page de démonstration. Aucun réseau, aucune nouvelle évaluation | `reports/` | `results/`, `docs/index.html` |

Pourquoi cet ordre : tout ce qui sert à écrire ou corriger une règle (inventaire, retours de la boucle,
seuil de fausses alertes) vient du **dev**. Le test n'entre qu'à l'étape 7, une fois les règles déclarées.
Sinon le chiffre final mesurerait la capacité à s'ajuster au test, pas la qualité des règles.

## 4. Le cœur : la boucle de correction

```mermaid
flowchart LR
    P["Prompt<br/>technique + inventaire du dev"] --> L["Gemini<br/>écrit une règle"]
    L --> V{"Validateur<br/>règle correcte ?"}
    V -- non --> F["Retour au LLM"]
    V -- oui --> C["Chainsaw<br/>dev + bénin dev"]
    C --> S{"Tout détecté et<br/>sous le seuil ?"}
    S -- oui --> K["Règle retenue"]
    S -- non --> F
    F --> P
```

Une **tentative** (`run_attempt` dans `experiment.py`) :

1. `prompts.build_task_prompt` construit le prompt : description de la technique, logsource imposée, champs
   présents dans le dev avec leur couverture (les champs rares sont signalés « à éviter »), valeurs du champ
   clé (`GrantedAccess` pour T1003.001) et modules de la pile d'appels. **Aucun nom d'outil, aucun nom de
   fichier** : le LLM doit décrire un comportement, pas une liste d'outils.
2. `llm.GeminiClient.generate` envoie le prompt. Chaque appel, reprises comprises, est compté dans un budget
   (`RequestBudget`, 40 requêtes par défaut). Les erreurs 429, 5xx et les délais réseau sont réessayés.
3. `validator.validate_rule` contrôle la réponse : un seul document YAML, taille bornée, règle acceptée par
   pySigma, condition analysée, logsource exacte, champs présents dans l'inventaire et assez fréquents,
   valeurs hexadécimales entre guillemets. Une règle refusée ne coûte aucune évaluation.
4. `evaluator.evaluate` mesure la règle sur les 6 fichiers d'attaque du dev, puis (si elle détecte quelque
   chose) sur les 263 fichiers d'autres techniques et sur le corpus bénin du dev (`benign.evaluate_benign`).
5. `is_success` : tout le dev détecté, aucun fichier d'autre technique en alerte, taux bénin sous le seuil.

En mode **boucle**, un échec produit un retour (`build_feedback`) et une nouvelle tentative, jusqu'à 5. Le
retour contient : les motifs de rejet du validateur, les fichiers d'attaque ratés avec leurs valeurs (données
publiques du dev), le nombre de fichiers d'autres techniques en alerte, et pour le corpus bénin **seulement
le nombre d'alertes, le taux et les masques d'accès**. Pour une technique dont le champ clé est du texte libre
(une ligne de commande), `retour_benin: comptes` supprime même les masques.

En mode **seul**, une tentative par essai, sans retour. La meilleure tentative d'un essai est choisie par
`score_key` : règle utilisable, puis sous le seuil, puis nombre de fichiers détectés, puis moins de faux
positifs.

## 5. Rôle de chaque fichier

### Racine du dépôt

| Fichier | Rôle |
|---|---|
| `README.md` | Présentation, résultats, limites, installation, commandes |
| `pyproject.toml` | Carte d'identité du paquet : nom, version, dépendances (plages compatibles), commande `purpleloop`, réglages de `pytest` et `ruff` |
| `requirements.txt` | Versions **exactes** des dépendances directes utilisées pour les résultats |
| `requirements-lock.txt` | Liste complète des paquets installés au moment des expériences (dépendances indirectes comprises) |
| `LICENSE` | Licence MIT du code (les données et outils tiers gardent la leur) |
| `.gitignore` | Exclut `.env` (clé API), `data/`, `tools/`, `.venv/` et les fichiers temporaires |
| `.gitattributes` | Normalise les fins de ligne entre Windows et Linux |
| `.github/workflows/ci.yml` | Intégration continue : à chaque publication, GitHub installe le paquet, lance `ruff`, les tests et `purpleloop --help` |
| `.env` (non versionné) | `GEMINI_API_KEY=…` ; ne doit jamais être commité ni copié dans un message |

### `src/purpleloop/` : le code

| Module | Étape | Rôle |
|---|---|---|
| `__init__.py` | – | Numéro de version (`0.2.0`) |
| `__main__.py` | – | Permet `python -m purpleloop` |
| `cli.py` | – | Point d'entrée unique `purpleloop <commande>` ; chaque sous-commande est déléguée à la fonction `main()` du module correspondant, importé seulement quand on l'utilise |
| `paths.py` | – | Racine du dépôt (modifiable par la variable `PURPLELOOP_ROOT`) |
| `technique.py` | toutes | Lit `techniques/<id>.yaml` et fournit l'objet `Technique` : logsource, événements cibles, champ clé, contexte, libellés, fichiers. Option `--technique` commune aux commandes |
| `prepare.py` | 1 | `data prepare` et `data check` : copies neutres depuis le dépôt source, contrôle du commit et des empreintes |
| `loader.py` | 1 | Manifeste (`load_manifest`), découpage par famille (`split_groups`), appel de `chainsaw search` (`run_search`), extraction des événements cibles, inventaire du dev (`build_inventory`), sous-commandes `data split` et `data inventory` |
| `scan.py` | 1 | `data scan` et `data qualify` : présence d'une technique, grille de qualification, critères de faisabilité. N'écrit que des comptes et des identifiants, jamais une ligne de commande |
| `prompts.py` | 2 | Consigne système et prompts (tâche initiale, retour de correction) ; la consigne demande d'ignorer toute instruction cachée dans les données |
| `llm.py` | 2 | **Seul module qui parle à l'API** : client Gemini, budget de requêtes, reprises, lecture de la clé dans `.env` |
| `validator.py` | 2 | Contrôle d'une règle avant toute évaluation (voir section 4) |
| `evaluator.py` | 3 | `purpleloop eval` : lance `chainsaw hunt`, vérifie le code de sortie et la cohérence du résultat, compte les alertes par fichier, verrouille le test derrière `--allow-test` |
| `benign.py` | 3 | Corpus bénin : contrôle des empreintes, nombre d'événements cibles (mis en cache), alertes, taux pour 10 000 événements et pour 100 événements cibles |
| `experiment.py` | 4 | `purpleloop run` : modes `seul` et `boucle`, tentative, retour, choix de la meilleure règle, rapport d'exécution |
| `results.py` | 5 | `purpleloop report` : tableau règle par règle et par mode (`results/resultats.md`, `.csv`) |
| `figures.py` | 5 | `purpleloop figures` : figure des alertes bénignes au test (`results/figure_resultats.png`) |
| `budget.py` | 5 | `purpleloop budget` : comparaison « seul » / « boucle » à nombre de requêtes égal |
| `replay.py` | 5 | `purpleloop replay` : rejoue une exécution enregistrée, itération par itération, avec les changements de la règle ; ni API ni données nécessaires |
| `webpage.py` | 5 | `purpleloop site` : génère `docs/index.html`, page autonome qui rejoue une exécution enregistrée en étapes. Lit seulement `reports/` ; s'arrête sans rien écrire si un rapport obligatoire manque, si une mesure est incohérente ou si une phrase de la page serait contredite |
| `clean_paths.py` | – | `purpleloop clean-paths` : retire les chemins absolus du poste des rapports |

### `techniques/` : une technique = un fichier

| Fichier | Rôle |
|---|---|
| `T1003.001.yaml` | Description commentée de T1003.001 : Sysmon événement 10 vers `lsass.exe`, champ clé `GrantedAccess`, contexte `CallTrace`, libellés, noms historiques des fichiers, famille G1 imposée en dev. Sert de modèle pour la technique suivante |
| `T1059.001.yaml` | Description de T1059.001 (PowerShell) : Sysmon événement 1. Utilisée par `data scan` et `data qualify` seulement ; le manifeste qu'elle déclare n'existe pas, car la technique est close sans évaluation |

### `tests/` : 124 tests automatiques

Les tests n'ont besoin ni de la clé API, ni de Chainsaw, ni des données : le LLM et Chainsaw sont remplacés
par des faux qui renvoient des réponses connues.

| Fichier | Ce qu'il vérifie |
|---|---|
| `test_loader.py` | Lecture du manifeste, découpage par famille, lecture de la sortie de Chainsaw, inventaire |
| `test_validator.py` | Chaque motif de refus d'une règle |
| `test_llm.py` | Client Gemini : budget, reprises (429, 5xx, délai réseau), erreurs |
| `test_evaluator.py` | Comptage des alertes, contrôle des codes de sortie, verrou du test |
| `test_evaluator_main.py` | Chemin complet de `purpleloop eval --benign` |
| `test_benign.py` | Empreintes, cache, taux, masques |
| `test_experiment.py` | Prompts, retour de la boucle, choix de la meilleure tentative, arrêt sur succès |
| `test_technique.py` | Configuration des techniques ; une technique fictive de type PowerShell fonctionne sans changer le code |
| `test_scan.py` | Comptage de présence, grille jamais écrasée, critères de faisabilité, grille incomplète refusée |
| `golden_t1003.json` | Sorties de référence de T1003.001 (prompt, retour, inventaire) : tests de **non-régression** qui garantissent que les résultats publiés restent reproductibles |
| `test_prepare.py` | Copies neutres : empreintes, fichiers absents, noms ambigus, commit différent |
| `test_results.py`, `test_figures.py`, `test_scripts_runs.py` | Tableaux, figure, comparaison à budget égal, rejeu ; ordre fixe des colonnes |
| `test_webpage.py` | Page de démonstration : 11 étapes, chiffres identiques aux rapports, échec si un rapport manque, aucun score pour T1059.001, aucune ressource externe, page publiée à jour |
| `test_cli.py`, `test_clean_paths.py` | Commande `purpleloop`, nettoyage des chemins |

### `reports/` : toutes les mesures

| Fichier | Rôle |
|---|---|
| `manifest_all.csv` | Les 277 fichiers d'attaque : identifiant neutre, tactique, nom d'origine, empreinte, alertes de la règle de référence, nombre d'accès à LSASS, famille d'outils, rôle (`positif_T1003_001`, `ambigu_exclu`, `autre_technique`) |
| `sources.json` | Versions figées : commit d'EVTX-ATTACK-SAMPLES, Chainsaw, Sysmon |
| `scan_T1059_001.json` | Présence de PowerShell dans les 277 fichiers et le corpus bénin du dev (comptes seulement) |
| `qualification_T1059_001.csv` | Grille de qualification : statut, scénario, source et justification des 12 fichiers |
| `split_T1003_001.json` | Familles et fichiers du dev et du test |
| `inventaire_champs_dev.json` | Inventaire du dev (ce que le LLM a le droit de connaître) |
| `benign_manifest.csv` | Fichiers bénins : nombre d'événements, empreinte, période, configuration Sysmon, rôle (dev ou test) |
| `benign_lsass_counts.json` | Cache du nombre d'accès à LSASS par fichier bénin |
| `runs/<mode>_<date>.json` | Une exécution : chaque tentative, sa règle, ses mesures, les jetons consommés |
| `eval_<regle>_dev.json`, `eval_<regle>_test.json` | Mesure d'une règle : alertes par fichier, résultats bénins |
| `ref_*.json` | Mesures des deux règles de référence (SigmaHQ d'origine et adaptée) |
| `regles_test_declarees.txt` | Les 10 règles déclarées **avant** l'ouverture du test |
| `test_final_console.txt` | Sortie brute de l'évaluation unique sur le test |

### `results/` : ce qui se lit

| Fichier | Rôle |
|---|---|
| `resultats.md`, `resultats.csv` | Tableau règle par règle et synthèse par mode |
| `comparaison_budget.md` | Comparaison à nombre de requêtes égal |
| `figure_resultats.png` | Figure du README |

### `rules/` : les règles Sigma

| Dossier ou fichier | Rôle |
|---|---|
| `ref_T1003.yml` | Règle SigmaHQ de référence, telle quelle |
| `t_b_sans_filtre_user.yml` | Référence adaptée à la main (sans le filtre `SourceUser`) |
| `generated/` | Toutes les règles écrites par Gemini : `<mode>_<date>_r<essai>_i<itération>.yml` |
| `exploration/` | Règles d'essai du diagnostic initial, conservées pour la traçabilité |

### `docs/`

| Fichier | Rôle |
|---|---|
| `ARCHITECTURE.md` | Ce document |
| `index.html` | Page de démonstration **générée** par `purpleloop site` : ne pas la modifier à la main |
| `.nojekyll` | Fichier vide : GitHub Pages sert le dossier tel quel |
| `JOURNAL.md` | Faits mesurés, décisions et corrections d'hypothèses, dans l'ordre chronologique |
| `AVANCEMENT.md` | Tâches réalisées et restantes |
| `QUALIFICATION_T1059_001.md` | Audit de T1059.001 : critères, preuves, limites, décision de clôture |

### Hors Git (sur le poste uniquement)

| Dossier | Contenu |
|---|---|
| `data/EVTX-ATTACK-SAMPLES/` | Clone du dépôt source (licence GPL-3.0, non redistribué) |
| `data/neutral_all/` | Les 277 copies `X001.evtx`… (recréées par `data prepare`) |
| `data/benign/` | Corpus bénin personnel (`zakaria_dev.evtx`, `zakaria_test.evtx`), jamais publié |
| `tools/chainsaw/` | Chainsaw 2.18.0 et son fichier de correspondance Sigma |
| `tools/sysmon/`, `tools/sysmon-config/` | Sysmon et la configuration `sysmonconfig-lsass.xml` utilisée pour le corpus bénin |

## 6. Dépendances entre modules

```mermaid
flowchart TD
    cli --> experiment & evaluator & loader & results & figures & budget & replay & webpage & clean_paths
    experiment --> llm & prompts & validator & evaluator & benign & loader & technique
    budget --> experiment
    replay --> experiment
    webpage --> experiment & results & scan & technique & paths
    benign --> evaluator & loader & technique
    evaluator --> loader & technique
    prompts --> technique & validator
    loader --> technique & paths
    loader -. data prepare/check .-> prepare
    loader -. data scan/qualify .-> scan
    scan --> benign & loader & technique
    technique --> paths
    prepare --> paths
```

Lecture : une flèche va du module qui utilise vers le module utilisé. Trois propriétés à retenir :

- `llm.py` n'est utilisé que par `experiment.py` : **un seul chemin mène à l'API**, ce qui rend le contrôle de
  ce qui est envoyé simple à vérifier ;
- `validator.py` et `llm.py` ne dépendent d'aucun autre module du paquet : ils se testent isolément ;
- les modules de rapport (`results`, `figures`, `budget`, `replay`, `webpage`) ne lisent que des fichiers déjà écrits :
  ils ne peuvent ni appeler l'API ni relancer une évaluation par erreur.

## 7. Principes de conception

| Principe | Comment il est appliqué |
|---|---|
| **Pas de fuite du test** | Découpage par famille d'outils ; `--allow-test` obligatoire ; inventaire et retours issus du dev seulement ; règles déclarées et commitées avant l'unique évaluation du test |
| **Confidentialité** | Vers Gemini : description, statistiques du dev, comptes ; jamais de journal bénin ni de chemin du poste ; corpus bénin hors Git ; adresse e-mail « noreply » dans les commits ; chemins relatifs dans les rapports |
| **Le LLM reste confiné au texte** | Il renvoie du YAML, contrôlé par le validateur avant toute exécution ; Chainsaw ne fait que lire des journaux ; la consigne système demande d'ignorer toute instruction cachée dans les données |
| **Reproductibilité** | Commit du dépôt source, empreintes des copies et du corpus bénin, versions des outils figées ; tableaux et figure régénérés à l'identique depuis `reports/` ; tests de non-régression |
| **Aucune erreur silencieuse** | Codes de sortie de Chainsaw vérifiés ; nombre d'alertes recoupé avec le résumé de Chainsaw ; une erreur d'exécution n'est jamais comptée comme « 0 alerte » |
| **Une technique = une configuration** | Tout ce qui est propre à une technique est dans `techniques/<id>.yaml` ; le code est le même pour toutes |
| **Présence n'est pas preuve** | Un fichier ne devient un positif qu'après qualification manuelle ; les critères de faisabilité sont fixés avant le balayage et une technique qui ne les atteint pas n'a pas de score |
| **Qualité vérifiée à chaque publication** | 124 tests, `ruff`, intégration continue GitHub |

## 8. Ajouter une technique

1. Copier `techniques/T1003.001.yaml` en `techniques/<id>.yaml` et l'adapter : logsource, événement Sysmon,
   filtre des événements cibles, champ clé, contexte, libellés, `retour_benin`.
2. `purpleloop data scan --technique <id>`, qualifier chaque fichier à la main, puis
   `purpleloop data qualify --technique <id>`. Si le résultat est `NON FAISABLE`, documenter et s'arrêter :
   c'est le cas de T1059.001 (`docs/QUALIFICATION_T1059_001.md`).
3. Construire son manifeste (rôles et familles d'outils des fichiers positifs) et le déclarer dans la clé
   `manifeste`.
4. `purpleloop data split --technique <id>`, puis `data inventory --technique <id>`.
5. Mesurer les règles de référence, fixer le seuil de fausses alertes **avant** le test.
6. `purpleloop run --technique <id> --mode seul`, puis `--mode boucle`.
7. Déclarer les règles, puis une seule évaluation : `purpleloop eval --technique <id> --scope test --allow-test --benign`.

## 9. Limites connues de l'architecture

- Les clés JSON des rapports gardent leurs noms historiques (`acces_lsass`, `pour_100_acces`) ; pour une
  autre technique, elles désignent ses événements cibles.
- Le manifeste a une colonne propre à T1003.001 (`Eid10Lsass`).
- Les titres de la figure et des tableaux de résultats décrivent T1003.001.
- Le corpus bénin vient d'un seul poste ; la mesure des fausses alertes vaut pour ce poste.
- Un seul modèle (`gemini-3.1-flash-lite`) et une seule technique (T1003.001) ont été mesurés.
- La qualification d'une technique est manuelle. Celle de T1059.001 repose sur un seul relecteur, et quatre
  fichiers indéterminés (X006, X007, X243, X250) n'ont pas eu d'audit complet.
