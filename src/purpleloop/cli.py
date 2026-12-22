"""Point d'entree unique : `purpleloop <commande> [options]`.

Chaque commande delegue a la fonction main() du module correspondant, qui garde ses
propres options (`purpleloop <commande> --help`). Les modules sont importes a la demande :
`purpleloop figures` n'a pas besoin de la cle API, `purpleloop replay` n'a pas besoin de Chainsaw.
"""
from __future__ import annotations

import importlib
import sys

from . import __version__

COMMANDS = {
    "data": ("loader", "Donnees : prepare, check, scan, qualify, split (dev/test), inventory (champs du dev)"),
    "eval": ("evaluator", "Evaluer une regle avec Chainsaw (dev, ou test avec --allow-test)"),
    "run": ("experiment", "Experience seul ou boucle (dev uniquement ; appelle l'API)"),
    "report": ("results", "Regenerer results/resultats.md et .csv a partir de reports/"),
    "figures": ("figures", "Regenerer results/figure_resultats.png"),
    "budget": ("budget", "Comparaison seul / boucle a budget de requetes egal"),
    "replay": ("replay", "Rejouer une execution enregistree (sans API ni donnees)"),
    "site": ("webpage", "Generer docs/index.html, la page de demonstration (rejeu etape par etape)"),
    "clean-paths": ("clean_paths", "Retirer les chemins absolus des rapports"),
}


def usage() -> str:
    width = max(map(len, COMMANDS))
    lines = [f"purpleloop {__version__}", "", "Usage : purpleloop <commande> [options]", "", "Commandes :"]
    lines += [f"  {name:<{width}}  {desc}" for name, (_, desc) in COMMANDS.items()]
    lines += ["", "Aide d'une commande : purpleloop <commande> --help"]
    return "\n".join(lines)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(usage())
        return 0
    if argv[0] in ("-V", "--version"):
        print(__version__)
        return 0
    name, rest = argv[0], argv[1:]
    if name not in COMMANDS:
        print(f"Commande inconnue : {name}\n", file=sys.stderr)
        print(usage(), file=sys.stderr)
        return 2
    module = importlib.import_module(f"purpleloop.{COMMANDS[name][0]}")
    sys.argv = [f"purpleloop {name}", *rest]  # pour que --help affiche le bon nom
    return int(module.main(rest) or 0)
