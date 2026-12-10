# Resultats T1003.001 (genere par scripts/make_results.py)

Seuil de faux positifs : 1.0 alerte pour 100 acces a LSASS (fixe avant le test).

| Regle | Mode | Dev detectes | Dev benin /100 | Test detectes | Test benin (alertes) | Test benin /100 | Sous le seuil FP |
|---|---|---|---|---|---|---|---|
| seul_20261209_111906_r1_i1 | seul | 6/6 | 15.958 | 3/4 | 649 | 13.785 | non |
| seul_20261209_111906_r2_i1 | seul | 4/6 | 0.0 | 3/4 | 0 | 0.0 | oui |
| seul_20261209_111906_r3_i1 | seul | 4/6 | 0.0 | 3/4 | 0 | 0.0 | oui |
| seul_20261209_111906_r4_i1 | seul | 6/6 | 15.958 | 3/4 | 649 | 13.785 | non |
| seul_20261209_111906_r5_i1 | seul | 4/6 | 0.0 | 3/4 | 0 | 0.0 | oui |
| boucle_20261209_114644_r1_i3 | boucle | 6/6 | 0.0 | 3/4 | 0 | 0.0 | oui |
| boucle_20261209_114644_r2_i2 | boucle | 6/6 | 0.0 | 3/4 | 0 | 0.0 | oui |
| boucle_20261209_114644_r3_i2 | boucle | 6/6 | 0.0 | 3/4 | 0 | 0.0 | oui |
| boucle_20261209_114644_r4_i2 | boucle | 6/6 | 0.0 | 3/4 | 0 | 0.0 | oui |
| boucle_20261209_114644_r5_i2 | boucle | 6/6 | 0.0 | 3/4 | 0 | 0.0 | oui |
| ref_originale | reference | 0/6 | 0.0 | 0/4 | 0 | 0.0 | oui |
| ref_adaptee | reference | 3/6 | 0.0 | 3/4 | 0 | 0.0 | oui |

## Par mode

| Mode | Regles | Sous le seuil FP au test | Detectes au test (moyenne) |
|---|---|---|---|
| seul | 5 | 3 | 3 |
| boucle | 5 | 5 | 3 |

Petit echantillon (6 fichiers dev, 4 fichiers test, 5 essais par mode) : constats, pas de test statistique.
