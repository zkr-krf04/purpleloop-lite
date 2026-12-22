from purpleloop import loader, scan, technique


def sample(sid, tact):
    return loader.Sample(id=sid, tactique=tact, original="o.evtx", sha256="0", detections=0, eid10_lsass=0,
                         groupe="", role="autre_technique")


def ev(image, cmd="secret"):
    return {"Event": {"EventData": {"Image": image, "CommandLine": cmd}}}


def test_t1059_configuration():
    t = technique.load("T1059.001")
    assert t.search_expr == "Event.System.EventID: =1" and t.logsource["category"] == "process_creation"
    assert t.retour_benin == "comptes" and t.champ_cle is None and t.role_positif == "positif_T1059_001"
    assert t.is_target({"Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe"})
    assert t.is_target({"Image": r"C:\Program Files\PowerShell\7\pwsh.exe"})
    assert not t.is_target({"Image": r"C:\Windows\System32\cmd.exe"})


def test_balayage_presence_et_diversite(tmp_path):
    t = technique.load("T1059.001")
    samples = [sample("X001", "Execution"), sample("X002", "Discovery"), sample("X003", "Execution")]
    data = {"X001": [ev(r"C:\W\powershell.exe", "secret 1"), ev(r"C:\W\powershell.exe", "SECRET  2"), ev(r"C:\W\cmd.exe")],
            "X002": [ev(r"C:\W\cmd.exe")]}

    def search(path):
        if path.stem == "X003":
            raise RuntimeError("fichier illisible")
        return data[path.stem]

    profiles, errors = scan.scan_files(samples, None, t, search=search)
    assert list(errors) == ["X003"]
    s = scan.summarize(samples, profiles)
    assert s["fichiers_presence"] == 1 and s["evenements_cibles"] == 2 and s["commandes_distinctes"] == 1
    grid = tmp_path / "g.csv"
    assert scan.write_grid(samples, profiles, grid) is True
    rows = scan.read_grid(grid)
    assert [r["Id"] for r in rows] == ["X001"] and rows[0]["Statut"] == ""
    assert "secret" not in (str(s) + grid.read_text(encoding="utf-8")).lower()
    grid.write_text("rempli a la main", encoding="utf-8")
    assert scan.write_grid(samples, profiles, grid) is False  # une grille remplie n'est jamais ecrasee
    assert grid.read_text(encoding="utf-8") == "rempli a la main"


def row(i, scenario, statut="confirme", source="doc", justif="j"):
    return {"Id": f"X{i:03}", "Statut": statut, "Scenario": scenario, "Source": source, "Justification": justif}


def test_faisabilite_exige_la_diversite():
    varied = [row(i, f"S{i % 5}") for i in range(8)]
    assert scan.assess(varied)["faisable"]
    assert not scan.assess([row(i, "S1") for i in range(8)])["faisable"]      # un seul scenario
    assert not scan.assess(varied[:7])["faisable"]                            # trop peu de confirmes
    presence = [row(i, "", "non_confirme", "") for i in range(20, 40)]
    assert scan.assess(varied + presence)["confirmes"] == 8                   # la presence ne compte pas
    assert not scan.assess([])["faisable"]


def test_grille_incomplete_refusee():
    varied = [row(i, f"S{i}") for i in range(8)]
    for bad in (row(9, "S", statut=""), row(9, "S", source=""), row(9, "S", justif=""), row(9, "")):
        r = scan.assess([*varied, bad])
        assert r["problemes"] and not r["faisable"]
