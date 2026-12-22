# Journal de bord — PurpleLoop Lite (21–22 novembre 2026)

Binôme : Zakaria Karafi, Younnes Chamawi — EMSI — encadrant : M. Hmimou.
Ce journal ne contient que des faits mesurés ou clairement marqués « à vérifier ».

## Environnement

Chainsaw 2.18.0, pySigma 2.1.0, Sysmon 15.22 (schéma 4.91), Python 3.14.2,
google-genai 3.6.1, modèle `gemini-3.1-flash-lite` (offre gratuite, projet « PurpleLoop Lite »).

## Données

- EVTX-ATTACK-SAMPLES : 277 fichiers `.evtx` utilisables (hors dossiers de métadonnées).
- 14 fichiers contiennent un accès Sysmon 10 vers `lsass.exe`.
- **10 positifs T1003.001** en 7 groupes (familles d'outils) G1–G7 ; **4 ambigus** exclus du
  score (X007, X095, X209, X252) ; **263 autres techniques**.
- Séparation dev/test **par groupe**, graine 42 : dev = G1, G2, G7 (6 fichiers),
  test = G3, G4, G5, G6 (4 fichiers). G1 imposé en dev (X043 inspecté à la main).
- Un échantillon de Defense Evasion (`X057`) est un vrai dump LSASS : le périmètre se fixe sur
  les données (événement 10 vers LSASS), pas sur le nom du dossier ni du fichier.

## Constats techniques

1. **Risque R2 confirmé.** La règle SigmaHQ originale donne **0/6** sur le dev dans Chainsaw
   2.18.0 : `SourceUser` n'est présent que dans 1 événement sur 10 et le filtre sur ce champ
   bloque la détection. Sans ce filtre (règle adaptée) : **3/6**. Le mécanisme exact dans
   Chainsaw n'a pas été vérifié dans son code, seulement isolé par essais.
2. **La règle de référence est volontairement étroite** : `GrantedAccess` limité à `0x1038`,
   `0x1438`, `0x143a`, `0x1fffff` ; `0x1010`, `0x1410` sont commentés (« too many false
   positives »). Dans le dev, 7 événements sur 10 ont d'autres masques.
3. **pySigma 2.1.0 ne vérifie pas la condition dans `.errors`** (un bloc inexistant passe) :
   le validateur parse explicitement la condition.
4. **Piège YAML** : `0x1010` sans guillemets est lu comme l'entier 4112. pySigma l'accepte ;
   les règles qui l'ont fait ont donné 0 détection. Le validateur le refuse.
5. **Defender / AMSI** : une ligne de commande contenant « Invoke-Mimikatz » a été bloquée
   (`Trojan:PowerShell/Mimikatz.A`), et un script contenant la chaîne aussi. Les exclusions de
   chemins ne suffisent pas. Contournement : copies à identifiants neutres (`X001…`).
6. **Défaut de mesure corrigé** : une première boucle PowerShell a donné « 3 détections » à
   tort (variable gardée d'une itération précédente après un lancement refusé). Vérité : 1.
   Le banc vérifie désormais le code de sortie et la cohérence JSON/résumé de Chainsaw.

## Résultats « LLM seul » (dev, température 0,4)

- v0, 3 essais, avant correction du validateur : 6/6, 0/6, 0/6 (hexadécimal non quoté).
- v1, 5 essais : 6/6 ×3, 4/6 ×2 ; 0/263 faux positifs sur les autres techniques (test faible :
  la plupart de ces fichiers n'ont aucun événement 10).
- Ambigus avec alerte (information) : 3/4 pour les règles 6/6, 2/4 pour les règles 4/6.

## Corpus bénin (Sysmon sur le PC de Zakaria)

- La configuration SwiftOnSecurity **désactive l'événement 10** (section `ProcessAccess` sans
  règle). Lot A (22:33→03:54) : 98 108 événements, **sans** événement 10 ; empreinte dans
  `reports/benign_manifest.csv`. Utile pour les autres techniques, pas pour T1003.001.
- Configuration modifiée `sysmonconfig-lsass.xml` (journal de 1 Go) : lot B en cours, export
  prévu lundi soir (`zakaria_B.evtx`).
- Accès bénins observés en 15 min : `svchost.exe` 0x1000 (22) et 0x2000 (4),
  `GamingServices.exe` 0x1000 (4), `MicrosoftEdgeUpdate.exe` 0x1000 (1).
- **Mesure sur ce petit échantillon** : règles « 6/6 » = 5 alertes bénignes ; règles « 4/6 »,
  référence originale et adaptée = 0. Le classement des règles s'inverse avec le corpus bénin.

## Décisions

- Le test n'est jamais utilisé par la boucle (`--allow-test` obligatoire dans l'évaluateur).
- Le prompt ne contient ni noms d'outils ni noms de fichiers (champs, valeurs de `GrantedAccess`,
  modules `.dll` de `CallTrace`).
- Confidentialité : l'offre gratuite de Gemini peut utiliser les contenus pour améliorer les
  produits Google. **Jamais** de journaux bénins ni de chemins de programmes vers l'API ; le
  retour de la boucle sur les faux positifs bénins contient seulement des comptes et des masques.
- Choix « zéro faux positif d'abord, puis détection » pour sélectionner la meilleure règle ;
  le seuil exact sur le corpus bénin sera fixé après les chiffres du lot B.

## À faire / non vérifié

- Export du lot B (lundi soir) et capture de Younnes sur son PC (même configuration).
- Évaluation bénigne dans le banc (alertes pour 10 000 événements) puis `seul` et `boucle` finaux.
- Évaluation finale sur le test avec `--allow-test`, une seule fois.
- Mettre à jour le cahier des charges (R2, inventaire des champs, F13, Defender, confidentialité).
- Non vérifié : mécanisme exact du blocage par `SourceUser` dans Chainsaw ; quotas de
  l'offre gratuite Gemini (non documentés publiquement, voir AI Studio) ; si `0x1000` est
  rare ou fréquent sur d'autres machines.

---

# Mise à jour — 4 au 10 décembre 2026 (projet individuel)

**Changement de périmètre (4 déc.)** : projet réalisé seul sur un seul PC. Plus de capture sur un
second poste ni de relecture croisée ; le corpus bénin est celui de Zakaria uniquement.

## Corpus bénin final

- Sysmon avec `sysmonconfig-lsass.xml`, 22 nov. → 4 déc. 2026 : 160 940 événements, 9 314 accès
  à LSASS (événement 10) dans le journal.
- Export coupé dans le temps au 28 nov. 00:00 UTC : `zakaria_dev.evtx` (55 945 événements,
  4 631 accès à LSASS) et `zakaria_test.evtx` (106 290 événements, 4 708 accès). Empreintes
  SHA-256 dans `reports/benign_manifest.csv` ; `benign.py` refuse un fichier modifié.
- Les lots partiels `zakaria_B*.evtx` sont obsolètes.

## Mesures (dev, bénin dev)

| Règle | Attaques dev | Bénin dev |
|---|---|---|
| Référence SigmaHQ | 0/6 | 0 |
| Référence adaptée | 3/6 | 0 |
| « seul » v1, règles à 6/6 (r1, r3, r5) | 6/6 | 739 alertes (15,96 pour 100 accès), tous `0x1000` |
| « seul » v1, règles à 4/6 (r2, r4) | 4/6 | 0 |

Seuil de faux positifs fixé à **1 alerte pour 100 accès à LSASS**. Les taux observés sont de
0 ou d'environ 16 : tout seuil entre 0,1 et 15 donne la même sélection.

## Expériences finales (dev) et test

- « seul », 5 essais : 6/6 ×2 (739 alertes bénignes, inutilisables), 4/6 ×3 (0 alerte).
- « boucle », 5 essais : 6/6 ×5, 0 alerte bénigne, 0/263 faux positifs, 2 à 3 itérations.
- **Correction d'une hypothèse** : j'avais attribué le 4/6 à `0x1000` ; faux. La règle « seul » à
  4/6 n'a pas `0x1010`, que la boucle ajoute (X017 : +2 alertes, X043 : +1). `0x1000` est la cause
  des 739 alertes des règles larges, pas de la détection de ces fichiers.
- **Test** (règles déclarées avant ouverture dans `reports/regles_test_declarees.txt`) : les 10
  règles détectent 3/4 (13 alertes, X027 raté). Bénin test : 0 alerte pour 8 règles, 649 alertes
  (13,8 pour 100 accès, tous `0x1000`) pour les deux règles « seul » larges.
  Références : originale 0/4, adaptée 3/4, 0 alerte bénigne.
- Conclusion mesurée : la boucle apporte la **fiabilité** (5/5 règles sous le seuil contre 3/5),
  pas un gain de détection au test.

## Incidents techniques

- Dépassement de délai réseau (60 s) : non réessayé, expérience interrompue. Corrigé dans
  `llm.py` (délai 120 s, timeouts réseau réessayés, comptés dans le plafond de requêtes).
- Erreur 503 du service pendant la boucle : relance après quelques minutes.
- `pytest` : dossier temporaire créé par une fenêtre administrateur ; utiliser `--basetemp=.pytest_tmp`.
- `benign_manifest.csv` : la colonne `Fichier` doit contenir le nom seul, pas le chemin.

## Non vérifié

- Pourquoi X027 est raté par toutes les règles (non étudié, pour ne pas ajuster sur le test).
- Mécanisme exact du blocage par `SourceUser` dans Chainsaw.
- Comportement sur d'autres postes ou d'autres modèles.

## 22 décembre 2026 : T1059.001 (PowerShell), étude close sans score

- **Critères fixés avant le balayage** : au moins 8 fichiers confirmés, au moins 5 scénarios, aucun
  scénario au-delà de 50 % des fichiers confirmés.
- **Balayage** : 277 fichiers, 0 erreur ; PowerShell présent dans 12 fichiers (16 lancements).
- **Corpus bénin dev** : 4 371 lancements en 6 jours, mais 11 commandes distinctes et 6 processus
  parents. Trop peu varié pour mesurer correctement les fausses alertes.
- **Correction de méthode** : j'avais d'abord traité la présence de PowerShell comme un positif ; faux.
  Un fichier n'est confirmé que si PowerShell exécute une étape du scénario documenté.
- **Audit** : huit fichiers relus en entier (X017, X030, X118, X137, X156, X157, X159, X226),
  empreintes conformes au manifeste.
- **Correction de X226, de confirmé à indéterminé** : l'élévation de privilèges est réalisée par
  PrintSpoofer avant l'exécution de PowerShell, qui n'est que le shell obtenu. X243 et X250, de même
  forme, étaient déjà indéterminés : X226 devait suivre la même règle.
- **Résultat** : 7 confirmés, 5 indéterminés, 0 rejeté. `purpleloop data qualify` répond
  `NON FAISABLE en l'etat`.
- **Décision** : pas de découpage, pas de règle générée, pas de score. Le minimum de 8 n'a pas été
  abaissé après coup.
- **Limites** : un seul relecteur ; règle de confirmation précisée pendant l'examen ; X006 et X007 non
  examinés, X243 et X250 sans audit complet. Le total de 7 pourrait changer.
- **Contrôles** : `ruff` sans erreur, 104 tests réussis, sur le poste et dans l'intégration continue
  (commit `e1088f8`).

Détail des preuves : `docs/QUALIFICATION_T1059_001.md`.
