# T1059.001 (PowerShell) : qualification et décision de clôture

Audit manuel du 22 décembre 2026. **Décision : aucun score de détection n'est publié pour
T1059.001.** Après audit, 7 fichiers sont confirmés, pour un minimum de 8 fixé avant le balayage.

Ce document explique comment les fichiers ont été qualifiés, ce qui a été trouvé et pourquoi la
technique s'arrête à l'étude de faisabilité. Les statuts font foi dans
`reports/qualification_T1059_001.csv`.

## 1. Critères

### Présence et confirmation

La **présence** d'un lancement de PowerShell (Sysmon, événement 1) ne prouve pas l'usage de la
technique : PowerShell sert aussi à des tâches normales. Un fichier ne devient un positif que si
ses événements rattachent PowerShell au scénario d'attaque documenté.

### Deux qualifications indépendantes

| Axe | Valeurs | Question posée |
|---|---|---|
| A. Technique | CONFIRMÉ / INDÉTERMINÉ / REJETÉ | PowerShell exécute-t-il une étape du scénario ? |
| B. Malveillance | MALVEILLANT CONFIRMÉ / INOFFENSIF OBSERVÉ / NON DÉMONTRÉ | L'action de PowerShell est-elle nuisible en elle-même ? |

L'axe A donne la colonne `Statut` de la grille. L'axe B n'existe que dans ce document et ne
compte pas dans la faisabilité.

Règle appliquée aux élévations de privilèges : si PowerShell est seulement la fenêtre obtenue
**après** l'attaque, le fichier est INDÉTERMINÉ.

### Faisabilité, fixée avant le balayage

- au moins 8 fichiers confirmés ;
- au moins 5 scénarios distincts ;
- aucun scénario au-delà de 50 % des fichiers confirmés.

Le nombre 8 est un choix pratique, pas un seuil scientifique. Il n'a pas été changé après coup.

### Méthode

Pour chaque fichier audité : contrôle de l'empreinte SHA-256 avec `reports/manifest_all.csv`,
lecture de tous les événements, arbre des processus par `ProcessGuid`, puis recherche des preuves
et des contradictions. Le code encodé a été décodé sans être exécuté.

## 2. Résultats

Balayage : 277 fichiers, 0 erreur, PowerShell présent dans 12 fichiers (16 lancements).

| Fichier | Scénario | A. Technique | B. Malveillance | Confiance (A) |
|---|---|---|---|---|
| X017 | Vol d'identifiants via PowerShell | CONFIRMÉ | MALVEILLANT CONFIRMÉ | Élevée |
| X030 | Découverte de la configuration IIS | CONFIRMÉ | MALVEILLANT CONFIRMÉ | Élevée |
| X118 | Événement pre-build Visual Studio | CONFIRMÉ | INOFFENSIF OBSERVÉ | Bonne |
| X137 | Usurpation par pass-the-hash local | CONFIRMÉ | MALVEILLANT CONFIRMÉ | Élevée |
| X156 | Shell distant par canal nommé | CONFIRMÉ | NON DÉMONTRÉ | Moyenne |
| X157 | Exécution par RDP | CONFIRMÉ | INOFFENSIF OBSERVÉ | Élevée |
| X159 | Exécution distante par service | CONFIRMÉ | MALVEILLANT CONFIRMÉ | Élevée |
| X226 | Élévation par usurpation de jeton | **INDÉTERMINÉ** | NON DÉMONTRÉ | Bonne |
| X243, X250 | Contournement UAC | INDÉTERMINÉ | non évaluée | audit complet non fait |
| X006, X007 | Tests automatisés multi-techniques | INDÉTERMINÉ | non évaluée | événements non examinés |

Total : **7 confirmés, 5 indéterminés, 0 rejeté**.

| Critère | Mesure | Atteint |
|---|---|---|
| Au moins 8 fichiers confirmés | 7 | **non** |
| Au moins 5 scénarios distincts | 7 | oui |
| Aucun scénario au-delà de 50 % | 1 fichier sur 7 (14 %) | oui |

## 3. Preuves et contradictions

Heures en UTC, telles qu'enregistrées par Sysmon.

**X017.** Le même processus PowerShell (1200) charge `cryptdll.dll`, `samlib.dll` et `vaultcli.dll`,
puis ouvre LSASS avec le masque `0x1010`, à 16:58 et à 17:01.
*Contre :* script non visible ; le lien avec BabyShark vient seulement du nom du fichier.

**X030.** Le serveur web (`w3wp.exe`) lance PowerShell avec une commande encodée. Le script déchiffre
deux fichiers temporaires et les exécute en mémoire ; 39 appels à `appcmd.exe` suivent, dont des
demandes de mots de passe.
*Contre :* contenu des deux fichiers absent ; des messages d'erreur figurent dans plusieurs appels ;
rien ne montre qu'un mot de passe a été obtenu.

**X118.** MSBuild lance `cmd.exe`, puis PowerShell, qui ouvre le Bloc-notes.
*Contre :* charge de démonstration ; la technique principale est l'exécution par MSBuild.

**X137.** PowerShell est relié à l'authentification NTLM de `user03` par le port 49925 ; le shell
obtenu tourne dans la session ainsi ouverte.
*Contre :* l'usage d'un hash n'est pas prouvé ; décalage de 59 s sur l'horodatage réseau.

**X156.** Un canal nommé est contacté et une connexion SMB arrive de 10.0.2.17, 7 s avant PowerShell.
`whoami /all` part 0,6 s après son lancement.
*Contre :* aucun identifiant ne relie le canal à PowerShell, le lien est seulement temporel.
C'est le plus fragile des confirmés.

**X157.** Après une connexion RDP, `powershell.exe` est inscrit dans la clé RunMRU, puis lancé 1 ms
plus tard. Il ouvre le Bloc-notes.
*Contre :* charge inoffensive ; une saisie manuelle dans la session laisserait des traces proches.

**X159.** Un service distant lance `cmd.exe`, puis PowerShell (SYSTEM, fenêtre cachée), qui charge du
code en mémoire et se connecte à 10.0.2.19:4444, la machine à l'origine de l'accès SMB.
*Contre :* le code chargé n'a pas été analysé ; « Meterpreter » vient du nom du fichier.

**X226.** Voir ci-dessous.

### Pourquoi X226 est passé de CONFIRMÉ à INDÉTERMINÉ

```text
cmd.exe (5428)
└─ PrintSpoofer.exe (6760)     IEUser   18:01:54.854
   └─ powershell.exe (1428)    SYSTEM   18:01:54.866
      └─ whoami.exe (6004)     SYSTEM   18:01:57.417
```

**L'élévation de privilèges est réalisée par PrintSpoofer avant l'exécution de PowerShell.** Le faux
canal `spoolss` est créé à 18:01:54.857 et contacté par le système à 18:01:54.863 ; PowerShell
démarre après, déjà en SYSTEM. Il n'est que le shell obtenu, et tout autre programme aurait pu le
remplacer. `whoami` vérifie le résultat, il ne réalise pas l'attaque.

Le premier statut était une erreur : X243 et X250, de même forme, étaient déjà INDÉTERMINÉS. La
malveillance de l'attaque elle-même ne fait pas de doute ; NON DÉMONTRÉ ne vise que l'action de
PowerShell.

## 4. Limites

- **Un seul relecteur**, non indépendant : les statuts ont d'abord été proposés à partir du nom des
  fichiers et de la chaîne de processus, puis vérifiés avec l'aide d'un assistant IA.
- **Règle précisée après avoir vu les données.** Les trois critères de faisabilité étaient fixés
  avant ; la règle de confirmation, elle, a été affinée pendant l'examen.
- **Quatre fichiers sans audit complet** : X006, X007, X243 et X250. Le total de 7 pourrait changer
  s'ils étaient audités.
- **Aucun journal de script PowerShell** (événement 4104) dans les fichiers audités : le contenu
  exécuté est rarement visible.
- **Journaux de laboratoire** : plusieurs charges sont de simples démonstrations.
- **Corpus bénin peu varié** : 4 371 lancements en 6 jours, mais 11 commandes distinctes et
  6 parents, sur un seul PC. Un taux de fausses alertes y serait trompeur.

## 5. Décision

T1059.001 est close comme **étude de faisabilité au résultat négatif**. Raisons :

1. Le minimum fixé avant le balayage n'est pas atteint. L'abaisser, ou requalifier d'autres fichiers
   pour l'atteindre, reviendrait à choisir le critère d'après le résultat.
2. Avec 7 fichiers à partager entre développement et test, un score porterait sur 3 ou 4 fichiers.
3. Le corpus bénin ne permet pas de mesurer correctement les fausses alertes.

En conséquence : pas de `manifest_T1059_001.csv`, pas de découpage, aucune règle générée ni évaluée
pour cette technique. Les résultats de T1003.001 ne sont pas concernés.

Ce que l'étude montre : le banc accepte une deuxième technique par simple configuration pour le
balayage, et le contrôle de qualification arrête le travail quand les données ne suffisent pas.

**Pour reprendre** : ajouter des sources publiques indépendantes avec journalisation des scripts,
auditer les quatre fichiers restants avec les mêmes critères, et utiliser un corpus bénin plus varié.

## 6. Traçabilité

Aucun journal EVTX ni aucune empreinte n'a été modifié. Un seul statut a changé : X226.

Les huit empreintes contrôlées correspondent au manifeste (début du SHA-256) :

| Fichier | SHA-256 | Fichier | SHA-256 |
|---|---|---|---|
| X017 | `3747c33a60a32142` | X156 | `efdb2b2f2dd0864e` |
| X030 | `5388d3281a902a1f` | X157 | `2c0aa9ea79dd513d` |
| X118 | `4faca379cd9e4545` | X159 | `18ffdda9c24e593d` |
| X137 | `b3cdcbad24144417` | X226 | `868533829b979d92` |

Contrôle reproductible :

```powershell
purpleloop data qualify --technique T1059.001
```

Résultat attendu : `NON FAISABLE en l'etat`, avec un code de sortie 1. C'est le comportement voulu,
pas une panne.
