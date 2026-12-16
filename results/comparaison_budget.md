# Comparaison a budget de requetes egal (genere par scripts/budget_matched.py)

Meilleur de 2 : toutes les combinaisons de 2 essais « seul » parmi les essais disponibles (10 combinaisons), choix par le critere du DEV (utilisable, sous le seuil, detection). Les combinaisons ne sont pas independantes : a lire comme un ordre de grandeur, pas comme une probabilite.

| Methode | Choix | Dev : succes complets | Dev : detectes (moy.) | Dev : sous le seuil | Test : detectes (moy.) | Test : sous le seuil |
|---|---|---|---|---|---|---|
| seul, 1 tirage (1 requete) | 5 | 0 | 4.8 | 3 | 3 | 3 |
| seul, meilleur de 2 tirages (2 requetes) | 10 | 0 | 4.2 | 9 | 3 | 9 |
| boucle (en moyenne 2.2 requetes) | 5 | 5 | 6 | 5 | 3 | 5 |

Petit echantillon (5 essais par mode) : constats, pas de test statistique.
