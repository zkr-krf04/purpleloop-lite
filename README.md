# PurpleLoop Lite

Banc en ligne de commande pour mesurer si un LLM (API Gemini, offre gratuite) écrit des règles
Sigma utilisables pour une technique MITRE ATT&CK, et si une **boucle de correction** (maximum
5 itérations) améliore le résultat. Technique traitée : **T1003.001** (lecture de la mémoire de
`lsass.exe`).

Projet individuel de Zakaria Karafi (EMSI, encadrant : M. Hmimou, année 2026-2027).
Ce n'est pas un produit de détection : c'est un banc de mesure sur un petit jeu de données.

## Principe

1. Le LLM reçoit une description de la technique et la liste des champs Sysmon réellement
   présents dans les journaux de **développement** (jamais de noms d'outils ni de fichiers).
2. Sa règle est validée par pySigma (syntaxe, condition, champs, valeurs hexadécimales citées).
3. Chainsaw évalue la règle sur des journaux EVTX d'attaque publics (EVTX-ATTACK-SAMPLES), sur
   263 fichiers d'autres techniques et sur un corpus bénin capturé avec Sysmon sur le PC de l'auteur.
4. Deux modes : **seul** (une génération, sans retour) et **boucle** (le retour liste les fichiers
   ratés et les faux positifs, sous forme de comptes et de masques `GrantedAccess` uniquement).

Découpage par familles d'outils : développement = 6 fichiers d'attaque, **test = 4 fichiers**
(verrouillés par `--allow-test`, évalués une seule fois). Corpus bénin coupé dans le temps
(dev 55 945 événements, test 106 290).

## Résultats (T1003.001, `gemini-3.1-flash-lite`, 5 essais par mode)

Seuil de faux positifs : 1 alerte pour 100 accès à LSASS, fixé avant le test. Détail dans
`results/resultats.md` (généré par `scripts/make_results.py`).

| | Règles sous le seuil FP au test | Détection au test | Détection au dev (règles sous le seuil) |
|---|---|---|---|
| LLM seul | 3 sur 5 | 3/4 | 4/6 |
| LLM avec boucle | 5 sur 5 | 3/4 | 6/6 |
| Référence SigmaHQ | 1 sur 1 | 0/4 | 0/6 |
| Référence adaptée (sans `SourceUser`) | 1 sur 1 | 3/4 | 3/6 |

Lecture prudente :
- La boucle rend le résultat **fiable** (aucune règle à 649 alertes bénignes) ; elle ne détecte
  pas plus au test que le LLM seul ni que la référence adaptée à la main.
- Les deux règles « seul » hors seuil acceptent `0x1000`, un accès courant de Windows et de
  logiciels ordinaires ; la boucle l'a retiré après le retour sur les faux positifs.
- Un fichier de test est raté par toutes les règles, référence adaptée comprise (cause non étudiée).

## Limites

- Petit échantillon : 6 fichiers dev, 4 fichiers test, 5 essais par mode. Constats, pas de test
  statistique.
- Corpus bénin d'**un seul poste** sur environ 12 jours : « 0 fausse alerte » vaut pour ce poste.
- Le filtre par `SourceImage` (svchost, csrss, wininit) est contournable par un attaquant qui
  agit depuis ces processus.
- La référence adaptée a été écrite après le diagnostic sur les données du dev.
- Un seul modèle, une seule technique pour l'instant.

## Arborescence

```
src/        loader, validator, llm, prompts, evaluator, benign, experiment
scripts/    make_results.py  (tableau de résultats à partir de reports/)
tests/      pytest (73 tests)
rules/      règle de référence, règles générées (rules/generated/)
reports/    manifestes, découpage, inventaire, résultats par règle et par expérience
results/    resultats.md, resultats.csv
docs/       JOURNAL.md (faits mesurés et décisions)
data/, tools/, .env, .venv : hors Git
```

## Installation (Windows, PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest -q tests --basetemp=.pytest_tmp
```

Clé API : fichier `.env` à la racine contenant `GEMINI_API_KEY=...` (ignoré par Git, ne jamais
la coller dans un message ni dans un script).

Non versionnés et à fournir : `tools\chainsaw\` (Chainsaw 2.18.0 et son mapping Sigma),
`data\neutral_all\` (copies d'EVTX-ATTACK-SAMPLES à identifiants neutres `X001…`),
`data\benign\` (corpus bénin personnel, **non publié** : voir confidentialité). Le détail de la
préparation est dans `docs/JOURNAL.md`.

## Commandes

```powershell
# évaluer une règle (dev) avec le bénin dev
python src\evaluator.py --rule rules\ref_T1003.yml --scope dev --benign

# expériences (dev uniquement ; appellent l'API)
python src\experiment.py --mode seul   --runs 5 --max-fp-per-100 1.0 --temperature 0.4
python src\experiment.py --mode boucle --runs 5 --max-iter 5 --max-requests 40 --max-fp-per-100 1.0 --temperature 0.4

# test : règles déclarées dans reports\regles_test_declarees.txt, évaluation unique
python src\evaluator.py --rule rules\generated\<regle>.yml --scope test --allow-test --benign

# tableau de résultats
python scripts\make_results.py
```

## Confidentialité

L'offre gratuite de Gemini peut utiliser les contenus pour améliorer les produits Google. Le banc
n'envoie donc **jamais** de journaux bénins ni de chemins de programmes : le retour de la boucle
contient seulement des comptes d'alertes, un taux et des masques `GrantedAccess`. Les journaux
bénins du poste ne sont pas dans Git. Le jeu de test n'est jamais vu par la boucle.

## Sources

EVTX-ATTACK-SAMPLES (sbousseaden), SigmaHQ, Chainsaw (WithSecure), pySigma, Sysmon (Sysinternals).
