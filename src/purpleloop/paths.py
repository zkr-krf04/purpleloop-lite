"""Racine du depot (src/purpleloop/paths.py -> ../..). PURPLELOOP_ROOT permet de la changer."""
import os
from pathlib import Path

ROOT = Path(os.environ.get("PURPLELOOP_ROOT", Path(__file__).resolve().parents[2])).resolve()
