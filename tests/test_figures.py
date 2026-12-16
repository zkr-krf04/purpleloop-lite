import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import make_figures as mf  # noqa: E402

CSV = """regle,mode,dev_detectes,test_benin_alertes,test_benin_pour_100,test_detectes
seul_x_r1_i1,seul,6/6,649,13.785,3/4
boucle_y_r2_i2,boucle,6/6,0,0.0,3/4
ref_originale,reference,0/6,0,0.0,0/4
"""


def test_figure_generee(tmp_path):
    f = tmp_path / "r.csv"
    f.write_text(CSV, encoding="utf-8")
    rows = mf.load(f)
    assert [r["mode"] for r in rows] == ["reference", "seul", "boucle"]
    assert mf.name(rows[1]) == "LLM seul, essai 1"
    out = mf.draw(rows, tmp_path / "f.png")
    assert out.stat().st_size > 10_000
