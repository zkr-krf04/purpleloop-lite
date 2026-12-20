"""Genere results/figure_resultats.png a partir de results/resultats.csv (aucun calcul nouveau).

Une ligne par regle : alertes benignes au test (pour 100 acces a LSASS), avec le seuil fixe
avant le test, et la detection dev / test ecrite a droite.

Usage : purpleloop figures   (lancer d'abord purpleloop report)
"""
from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

from .loader import ROOT

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

CSV = ROOT / "results" / "resultats.csv"
OUT = ROOT / "results" / "figure_resultats.png"
FP_MAX = 1.0
COLORS = {"reference": "#8a8a8a", "seul": "#257de0", "boucle": "#f47230"}
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"
LABEL = {"reference": "Référence", "seul": "LLM seul", "boucle": "LLM + boucle"}


def load(path: Path = CSV) -> list:
    with open(path, encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    order = {"reference": 0, "seul": 1, "boucle": 2}
    return sorted(rows, key=lambda r: (order[r["mode"]], r["regle"]))


def name(r: dict) -> str:
    if r["mode"] == "reference":
        return {"ref_originale": "SigmaHQ d'origine", "ref_adaptee": "SigmaHQ adaptée"}.get(r["regle"], r["regle"])
    run = [p for p in r["regle"].split("_") if p.startswith("r") and p[1:].isdigit()]
    return f"{LABEL[r['mode']]}, essai {run[0][1:] if run else '?'}"


def draw(rows: list, out: Path = OUT) -> Path:
    n = len(rows)
    fig, ax = plt.subplots(figsize=(9, 0.42 * n + 1.6), dpi=150)
    ys = list(range(n))[::-1]
    xmax = max(float(r["test_benin_pour_100"] or 0) for r in rows) * 1.15 or 2
    for y, r in zip(ys, rows, strict=True):
        x = float(r["test_benin_pour_100"] or 0)
        ax.plot([0, x], [y, y], color=COLORS[r["mode"]], lw=2, solid_capstyle="round", zorder=2)
        ax.scatter([x], [y], s=70, color=COLORS[r["mode"]], edgecolor="white", linewidth=2, zorder=3)
        if x > 0:
            ax.text(x, y + 0.32, f"{r['test_benin_alertes']} alertes", ha="center", va="bottom",
                    fontsize=8, color=INK2)
        for xt, key in ((1.04, "dev_detectes"), (1.15, "test_detectes")):
            ax.text(xt, y, r[key], transform=ax.get_yaxis_transform(), ha="center", va="center",
                    fontsize=9, color=INK)
    for xt, t in ((1.04, "Dev"), (1.15, "Test")):
        ax.text(xt, n - 0.2, t, transform=ax.get_yaxis_transform(), ha="center", va="bottom",
                fontsize=9, color=INK2, fontweight="bold")
    ax.text(1.095, n + 0.35, "Attaques détectées", transform=ax.get_yaxis_transform(),
            ha="center", va="bottom", fontsize=9, color=INK2)
    ax.axvline(FP_MAX, color=INK2, lw=1, ls=(0, (4, 3)), zorder=1)
    ax.text(FP_MAX, -0.9, f" seuil fixé avant le test ({FP_MAX:g})", fontsize=8, color=INK2, va="center")
    ax.set_yticks(ys, [name(r) for r in rows], fontsize=9, color=INK)
    ax.set_xlim(-0.3, xmax)
    ax.set_ylim(-1.3, n + 0.9)
    ax.set_xlabel("Alertes sur le corpus bénin de test, pour 100 accès à LSASS", fontsize=9, color=INK2)
    ax.grid(axis="x", color=GRID, lw=0.8, zorder=0)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(axis="both", length=0, colors=INK2)
    ax.set_title("T1003.001 : toutes les règles du LLM détectent 3/4 au test ;\n"
                 "seule la boucle ne produit aucune règle bruyante (5 essais par mode)",
                 fontsize=11, color=INK, loc="left", pad=22)
    fig.subplots_adjust(left=0.22, right=0.80)
    fig.savefig(out, facecolor="white")
    plt.close(fig)
    return out


def main(argv=None) -> int:
    print(f"Ecrit : {draw(load())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
