import json

import pytest

from purpleloop import loader, prepare


def sample(sid, tact, name, data):
    return loader.Sample(id=sid, tactique=tact, original=name, sha256=prepare.hashlib.sha256(data).hexdigest(),
                         detections=0, eid10_lsass=0, groupe="", role="autre_technique")


def source(tmp_path):
    src = tmp_path / "src"
    (src / "Credential Access" / "sous").mkdir(parents=True)
    (src / "Execution").mkdir()
    (src / "Credential Access" / "sous" / "a.evtx").write_bytes(b"AAA")
    (src / "Execution" / "b.evtx").write_bytes(b"BBB")
    (src / "racine.evtx").write_bytes(b"RRR")  # ignore : pas sous un dossier de tactique
    return src


def test_prepare_puis_check(tmp_path):
    src, out = source(tmp_path), tmp_path / "neutral"
    samples = [sample("X001", "Credential Access", "a.evtx", b"AAA"), sample("X002", "Execution", "b.evtx", b"BBB")]
    r = prepare.prepare(samples, src, out)
    assert r["copies"] == ["X001", "X002"] and (out / "X001.evtx").read_bytes() == b"AAA"
    assert prepare.prepare(samples, src, out)["deja_conformes"] == ["X001", "X002"]
    assert prepare.check(samples, out)["conformes"] == ["X001", "X002"]


def test_problemes_detectes(tmp_path):
    src, out = source(tmp_path), tmp_path / "neutral"
    samples = [sample("X001", "Credential Access", "a.evtx", b"autre version"),
               sample("X002", "Execution", "absent.evtx", b"BBB")]
    r = prepare.prepare(samples, src, out)
    assert r["empreinte_differente"] == ["X001"] and r["absents_de_la_source"] == ["X002"]
    assert not (out / "X001.evtx").exists()  # jamais de copie non conforme
    out.mkdir(exist_ok=True)
    (out / "X002.evtx").write_bytes(b"modifie")
    c = prepare.check(samples, out)
    assert c["absents"] == ["X001"] and c["empreinte_differente"] == ["X002"]


def test_nom_ambigu(tmp_path):
    src = source(tmp_path)
    (src / "Execution" / "sous").mkdir()
    (src / "Execution" / "sous" / "b.evtx").write_bytes(b"B2")
    with pytest.raises(ValueError, match="double"):
        prepare.index_source(src)


def test_sources_figees():
    s = prepare.load_sources()
    assert len(s["evtx_attack_samples"]["commit"]) == 40 and s["chainsaw"]["version"] == "2.18.0"


def test_commit_different_arrete(tmp_path, monkeypatch, capsys):
    src = source(tmp_path)
    monkeypatch.setattr(prepare, "git_commit", lambda repo: "0" * 40)
    args = type("A", (), {"source": str(src), "out": str(tmp_path / "n"), "allow_other_commit": False})()
    assert prepare.cmd_prepare(args, []) == 1
    assert "Arret" in capsys.readouterr().out
    args.allow_other_commit = True
    assert prepare.cmd_prepare(args, []) == 0
    json.dumps(prepare.load_sources())
