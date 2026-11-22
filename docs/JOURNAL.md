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
