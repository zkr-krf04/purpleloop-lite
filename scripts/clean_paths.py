"""Retire les chemins absolus du projet (ex. C:\\Users\\<nom>\\...\\purpleloop-lite\\) des fichiers
de reports/ et results/, et convertit en UTF-8 les fichiers ecrits en UTF-16 par PowerShell.

Par defaut, n'ecrit rien et liste les fichiers concernes. Avec --apply, les corrige.
Le chemin du projet est calcule depuis l'emplacement du script : aucun nom n'est code en dur.

Usage : python scripts/clean_paths.py           (verification)
        python scripts/clean_paths.py --apply   (correction)
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIRS = ("reports", "results")
EXTS = {".json", ".txt", ".md", ".csv"}


def decode(raw: bytes) -> tuple:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16"), True
    return raw.decode("utf-8-sig"), False


def patterns(root: Path) -> list:
    """Le prefixe du projet sous ses formes : brut, echappe en JSON, avec des /."""
    base = str(root)
    forms = {base, json.dumps(base)[1:-1], base.replace("\\", "/")}
    out = []
    for f in sorted(forms, key=len, reverse=True):
        sep = r"(\\\\|\\|/)?" if "\\" in f else r"/?"
        out.append(re.compile(re.escape(f) + sep, re.IGNORECASE))
    return out


def clean_text(text: str, root: Path = ROOT) -> str:
    for rx in patterns(root):
        text = rx.sub("", text)
    return text


def scan(root: Path = ROOT, apply: bool = False) -> list:
    changed = []
    for d in DIRS:
        for f in sorted((root / d).rglob("*")):
            if not f.is_file() or f.suffix.lower() not in EXTS:
                continue
            text, utf16 = decode(f.read_bytes())
            new = clean_text(text, root)
            if new != text or utf16:
                changed.append((f.relative_to(root).as_posix(), utf16))
                if apply:
                    f.write_text(new, encoding="utf-8", newline="")
    return changed


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--apply", action="store_true")
    args = p.parse_args(argv)
    changed = scan(apply=args.apply)
    for name, utf16 in changed:
        print(f"{'corrige' if args.apply else 'a corriger'} : {name}" + ("  (UTF-16 -> UTF-8)" if utf16 else ""))
    print(f"{len(changed)} fichier(s)" + ("" if args.apply else " ; relancer avec --apply pour corriger"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
