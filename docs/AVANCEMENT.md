# PurpleLoop Lite — Avancement du projet

État au **10 décembre 2026** (jour 29 sur 47 : 12 novembre → 28 décembre 2026).
Mise à jour partielle le **22 décembre 2026** : T1059.001 (tâches 6 et 22) et nombre de tests (tâche 19).
Projet initié conjointement par Zakaria Karafi et Younnes Chamawi, puis poursuivi individuellement par Zakaria Karafi à partir du 5 décembre 2026.
Depuis cette date, il n'y a plus de second PC ni de relecture croisée. EMSI, encadrant : M. Hmimou.

**Principe du projet** : un banc en ligne de commande où un LLM (Gemini, offre gratuite) écrit des règles
Sigma pour des techniques MITRE ATT&CK. Chaque règle est validée (pySigma), testée avec Chainsaw sur des
journaux EVTX publics (attaques) et sur des journaux normaux (corpus bénin), puis corrigée dans une boucle
(5 itérations maximum). On compare « LLM seul » et « LLM avec boucle ».

**Résultat principal (T1003.001, 5 essais par mode)** : au test, les 10 règles du LLM détectent 3/4 fichiers,
comme la référence adaptée à la main (0/4 pour la référence SigmaHQ d'origine). La boucle apporte la
**fiabilité** : 5 règles sur 5 sous le seuil de fausses alertes, contre 3 sur 5 pour le LLM seul (les 2 autres
acceptent `0x1000` : 649 alertes bénignes au test). Constat sur petit échantillon, pas de test statistique.

---

## 1. Tâches réalisées

| # | Tâche | Explication | Livrable |
|---|---|---|---|
| 1 | Choix et cadrage du projet | Sélection de PurpleLoop Lite ; décisions de départ : 12 nov → 28 déc, Gemini gratuit, ligne de commande seule, pas de machine virtuelle ni d'attaque réelle. | Cahier des charges v1.0 |
| 2 | Cahier des charges (LaTeX) | Besoins, existant, solution, spécifications, architecture, sécurité, planning, tests, annexes (v1.0 du 11 nov., écrit pour un binôme). | PDF de 59 pages |
| 3 | Environnement de travail | Git, environnement virtuel Python, pySigma, Chainsaw 2.18.0, jeux de données (EVTX-ATTACK-SAMPLES, SigmaHQ), exclusions Defender, `.gitignore` (données, outils, clé hors Git). | Dépôt `purpleloop-lite` |
| 4 | Contrôle positif du pipeline | Vérifier que Chainsaw applique une règle Sigma connue sur un échantillon connu. A révélé que la règle SigmaHQ T1003 donne 0 détection à cause du champ `SourceUser` (risque R2 confirmé). | `rules/ref_T1003*.yml` |
| 5 | Périmètre des données T1003.001 | Scan de 277 fichiers : 14 contiennent un accès Sysmon 10 vers LSASS → 10 positifs (7 groupes d'outils), 4 ambigus exclus du score, 263 d'autres techniques. Identifiants neutres (X001…) pour éviter Defender/AMSI. | `reports/manifest_all.csv` |
| 6 | `loader.py` : manifeste et séparation | Séparation dev/test **par groupe d'outils**, graine fixe 42 : dev = 6 fichiers, test = 4 (test verrouillé). | `src/loader.py`, `reports/split_T1003_001.json` |
| 7 | Inventaire des champs | Champs réellement présents dans le dev, valeurs de `GrantedAccess`, modules de `CallTrace` : contexte du LLM et du validateur (dev uniquement). | `reports/inventaire_champs_dev.json` |
| 8 | `evaluator.py` | Lance Chainsaw ; un fichier est « détecté » s'il produit ≥ 1 alerte ; vérifie code de sortie et cohérence JSON ; test bloqué sans `--allow-test` ; options `--negatives` et `--benign`. | `src/evaluator.py` |
| 9 | `validator.py` | YAML en lecture sûre, taille bornée, pySigma, condition analysée explicitement, logsource attendue, champs présents dans l'inventaire, hexadécimal non quoté refusé. | `src/validator.py` |
| 10 | `llm.py` : client Gemini | Seul module qui parle à l'API : clé dans `.env`, budget de requêtes, relances sur 429/5xx **et timeouts réseau**, délai 120 s. | `src/llm.py` |
| 11 | `prompts.py` et `experiment.py` | Prompts sans noms d'outils ni de fichiers ; modes `seul` et `boucle` (retour : fichiers ratés, faux positifs en comptes et masques seulement) ; sélection : utilisable, sous le seuil, détection. | `src/prompts.py`, `src/experiment.py` |
| 12 | Premières expériences « LLM seul » | v0 : hexadécimal non quoté lu comme entier ; v1 : 6/6 ×3, 4/6 ×2 ; référence adaptée 3/6. | `reports/runs/` |
| 13 | Corpus bénin | Sysmon avec configuration dédiée (la configuration standard désactive l'événement 10) : 22 nov → 4 déc., 160 940 événements. Export coupé dans le temps : dev 55 945 événements (4 631 accès LSASS), test 106 290 (4 708). Empreintes SHA-256 vérifiées avant chaque mesure. | `reports/benign_manifest.csv` |
| 14 | `benign.py` | Évaluation sur le corpus bénin : alertes pour 10 000 événements et pour 100 accès à LSASS ; seuls des comptes et des masques sortent (jamais de chemins). | `src/benign.py` |
| 15 | Mesures de référence sur le bénin dev | Références : 0 alerte ; règles « seul » larges : 739 alertes (15,96 pour 100), tous `0x1000`. Seuil fixé à 1 alerte pour 100 accès (aucun classement ne change entre 0,1 et 15). | `reports/*_benin_dev.json` |
| 16 | Expériences finales (dev) | « seul » : 5 essais (6/6 ×2 inutilisables, 4/6 ×3 propres). « boucle » : 5 essais, tous 6/6 avec 0 alerte bénigne et 0/263 faux positifs, en 2 à 3 itérations (ajout de `0x1010`, retrait de `0x1000`). | `reports/runs/` |
| 17 | Évaluation unique sur le test | 10 règles déclarées avant ouverture : toutes 3/4 ; bénin test : 0 alerte pour 8 règles, 649 pour les 2 règles « seul » larges. Références : 0/4 et 3/4. | `reports/eval_*_test.json`, `regles_test_declarees.txt` |
| 18 | Tableau de résultats généré | Script sans réseau ni évaluation, à partir de `reports/` ; colonne « sous le seuil FP » (pas « utilisable » : la référence d'origine ne détecte rien). | `scripts/make_results.py`, `results/` |
| 19 | Tests automatisés | 104 tests `pytest` réussis au 22 décembre (78 au 10 décembre), avec un faux LLM : séparation, validateur, évaluateur, client, boucle, bénin, résultats, techniques, balayage et qualification. | `tests/` |
| 20 | Documentation | `README.md` (principe, résultats, limites, installation, commandes) et `docs/JOURNAL.md` (constats, mesures, décisions, corrections d'hypothèses, incidents). | `README.md`, `docs/` |
| 21 | Dépôt Git propre | Tout commité : code, règles générées, rapports, tests ; dossiers temporaires de pytest ignorés. | voir `git log` |
| 22 | Étude de faisabilité T1059.001 (22 déc.) | **Résultat négatif, sans score.** PowerShell présent dans 12 fichiers sur 277 ; après audit manuel, 7 confirmés et 5 indéterminés, pour un minimum de 8 fixé avant le balayage. X226 corrigé de confirmé à indéterminé. | `docs/QUALIFICATION_T1059_001.md`, `reports/qualification_T1059_001.csv` |

Décisions de méthode : jamais de journaux bénins ni de chemins de programmes envoyés à l'API (l'offre gratuite
peut servir à améliorer les produits Google) ; test jamais vu par la boucle et évalué une seule fois ; règles à
évaluer déclarées avant l'ouverture du test ; pas de réglage des règles à partir des résultats du test.

---

## 2. Tâches restantes pour finaliser le projet

Priorité : **P1** indispensable, **P2** important, **P3** si le temps le permet. Dates indicatives (18 jours).

| # | Tâche | Explication | Priorité | Date |
|---|---|---|---|---|
| 1 | Contrôles de sécurité du dépôt | Vérifier qu'aucune clé, aucun journal bénin ni chemin personnel n'est dans Git ni dans les rapports ; documenter. | P1 | 11 déc. |
| 2 | Nettoyage du dépôt | Supprimer les règles d'essai (`test_*.yml`, `t_a_*`), ajouter `.gitattributes` (fins de ligne), `pytest` dans `requirements.txt` (déjà présent : vérifier). | P2 | 11 déc. |
| 3 | Figures du rapport | Graphiques (détection dev/test, taux de fausses alertes, itérations de la boucle) générés par script à partir de `reports/`. | P1 | 12–14 déc. |
| 4 | Rapport final | Contexte, méthode, résultats, discussion, limites (petits effectifs, un seul poste, filtre `SourceImage` contournable, X027 non étudié), ouvertures. | P1 | 12–20 déc. |
| 5 | Analyse a posteriori de X027 | Regarder les masques de ce fichier raté par toutes les règles, **pour le rapport seulement**, sans modifier les règles (le test est consommé). | P3 | 14 déc. |
| 6 | 2ᵉ technique (T1059.001) | Généraliser le code (logsource, inventaire, périmètre par technique), choisir les échantillons, découper, mesurer. **Close le 22 décembre sans score** : code généralisé et échantillons audités, mais trop peu de fichiers confirmés pour découper et mesurer (voir tâche 22 de la partie 1). | P3 | **Close** |
| 7 | Variantes et robustesse (TR1–TR6) | Journaux modifiés (renommage du processus, autre masque) : faisabilité dans Chainsaw non vérifiée. Perspective par défaut. | P3 | — |
| 8 | Mise à jour du cahier des charges | Avenant « révision 1.1 » (projet individuel, écarts au plan, R2, corpus bénin, résultats) car le fichier LaTeX source n'est plus disponible ; version complète 2.0 seulement si demandé. | P2 | 18–22 déc. |
| 9 | Démonstration | Scénario court : une règle générée, sa validation, son test, sa correction dans la boucle ; commandes prêtes à rejouer. | P2 | 21–24 déc. |
| 10 | Valeur pour le CV | 3 à 4 lignes de CV et une courte présentation pour la recherche de PFE, avec les résultats **nuancés**. | P1 | 22–25 déc. |
| 11 | Validation avec M. Hmimou | Points ouverts du cahier (filière, hypothèses V1–V10), présentation des résultats. | P2 | 22–26 déc. |
| 12 | Fin de capture Sysmon | Une fois les exports vérifiés et sauvegardés : arrêter ou désinstaller Sysmon (`Sysmon64.exe -u`), sauvegarder les EVTX bénins hors du PC. | P2 | 12 déc. |
| 13 | Livraison | Relecture finale, dépôt à jour, README testé sur une copie propre, remise. | P1 | 26–28 déc. |

## 3. Points de vigilance (non vérifiés à ce jour)

- Le mécanisme exact du blocage par `SourceUser` dans Chainsaw est isolé par essais, pas confirmé dans son code.
- Les quotas de l'offre gratuite Gemini ne sont pas documentés publiquement ; deux incidents (timeout, 503) sans perte de résultats.
- Petits effectifs (6 fichiers de dev, 4 de test, 5 essais par mode) : des constats, pas de statistiques.
- Corpus bénin d'un seul PC sur 12 jours : « 0 fausse alerte » vaut pour ce poste.
- La référence adaptée a été écrite après le diagnostic sur les données du dev.
- Le fichier raté au test (X027) n'est pas expliqué.
- Un seul modèle (`gemini-3.1-flash-lite`) et une seule technique mesurés.
- T1059.001 : audit par un seul relecteur ; X006, X007, X243 et X250 n'ont pas eu d'audit complet, le total de
  7 confirmés pourrait donc changer.
