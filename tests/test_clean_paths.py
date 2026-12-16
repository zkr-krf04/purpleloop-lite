import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "src"))
import clean_paths as cp  # noqa: E402

import loader  # noqa: E402


def test_chemins_retires_et_utf16_converti(tmp_path):
    root = tmp_path / "proj"
    (root / "reports").mkdir(parents=True)
    rule = str(root / "rules" / "generated" / "x.yml")
    (root / "reports" / "a.json").write_text(json.dumps({"regle": rule}), encoding="utf-8")
    (root / "reports" / "b.txt").write_text(f"Ecrit : {root / 'reports' / 'c.json'}\n", encoding="utf-16")
    (root / "reports" / "ok.json").write_text('{"regle": "rules/ref.yml"}', encoding="utf-8")
    changed = cp.scan(root, apply=True)
    assert [c[0] for c in changed] == ["reports/a.json", "reports/b.txt"]
    assert str(tmp_path) not in (root / "reports" / "a.json").read_text(encoding="utf-8")
    assert json.loads((root / "reports" / "a.json").read_text())["regle"].replace("\\", "/") == "rules/generated/x.yml"
    assert (root / "reports" / "b.txt").read_text(encoding="utf-8").strip().replace("\\", "/") == "Ecrit : reports/c.json"
    assert cp.scan(root) == []


def test_relative_to_root():
    assert loader.relative_to_root(loader.ROOT / "rules" / "ref.yml") == "rules/ref.yml"
    assert loader.relative_to_root("/ailleurs/regle.yml") == "regle.yml"
