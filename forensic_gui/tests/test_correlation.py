import json

import pytest

from forensic_gui import i18n
from forensic_gui.core import findings
from forensic_gui.core.correlation import Params, build_graph, correlate, propagate, tactic_of
from forensic_gui.core.correlation.chainrank import SEVERITY_WEIGHT
from forensic_gui.core.correlation.render import chains_html
from forensic_gui.core.findings import Finding
from forensic_gui.core.results import parse_vol_json


def T(plugin, rows):
    return parse_vol_json(json.dumps(rows), plugin)


def scenario():
    ps = [
        {"PID": 4, "PPID": 0, "ImageFileName": "System", "CreateTime": "2026-01-01T08:00:00"},
        {"PID": 500, "PPID": 4, "ImageFileName": "wininit.exe", "CreateTime": "2026-01-01T08:00:01"},
        {"PID": 510, "PPID": 500, "ImageFileName": "services.exe", "CreateTime": "2026-01-01T08:00:02"},
        {"PID": 800, "PPID": 4, "ImageFileName": "WINWORD.EXE", "CreateTime": "2026-01-01T09:00:00"},
        {"PID": 801, "PPID": 800, "ImageFileName": "powershell.exe", "CreateTime": "2026-01-01T09:00:05"},
        {"PID": 900, "PPID": 801, "ImageFileName": "rundll32.exe", "CreateTime": "2026-01-01T09:00:30"},
        {"PID": 950, "PPID": 4, "ImageFileName": "updater.exe", "CreateTime": "2026-01-01T09:05:00"},
    ] + [{"PID": 600 + i, "PPID": 510, "ImageFileName": "svchost.exe", "CreateTime": "2026-01-01T08:01:00"}
         for i in range(30)]
    cmd = [
        {"PID": 801, "Process": "powershell.exe",
         "Args": "powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"},
        {"PID": 950, "Process": "updater.exe", "Args": "updater.exe --c2 8.8.4.4"},
    ]
    mal = [{"PID": 900, "Process": "rundll32.exe", "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "4d 5a"}]
    net = [{"ForeignAddr": "8.8.4.4", "ForeignPort": 443, "State": "ESTABLISHED", "Owner": "rundll32.exe", "PID": 900}]
    tabs = [T("windows.pslist.PsList", ps), T("windows.cmdline.CmdLine", cmd),
            T("windows.malware.malfind.Malfind", mal), T("windows.netscan.NetScan", net)]
    return {t.plugin: t for t in tabs}


def test_chain_is_reconstructed_and_ordered():
    res = scenario()
    corr = correlate(res, findings.analyze(res))
    assert len(corr.campaigns) == 1
    c = corr.campaigns[0]
    assert c.pids == [801, 900]                       # creation-time order
    assert [i.label for i in c.infrastructure] == ["8.8.4.4"]
    assert c.tactics == ["execution", "defense-evasion", "command-and-control"]
    assert c.consistency == 1.0
    assert 0.9 < c.score <= 1.0


def test_pivot_leads_surface_unflagged_related_processes():
    res = scenario()
    c = correlate(res, findings.analyze(res)).campaigns[0]
    pids = {p.pid for p in c.pivots}
    assert 950 in pids and 800 in pids                # shares the C2 IP / is the document parent
    assert all(p.prior == 0.0 for p in c.pivots)


def test_hub_damping_protects_service_children():
    res = scenario()
    f = findings.analyze(res) + [Finding("bad_parent", "high", "x", "e", "T1036.005", 510, "services.exe")]
    on = correlate(res, f, Params(hub_damping=True)).scores["proc:601"].score
    off = correlate(res, f, Params(hub_damping=False)).scores["proc:601"].score
    assert on < off and on < 0.12                     # 30 svchost children must not inherit the alert


def test_propagation_converges_and_is_bounded():
    res = scenario()
    corr = correlate(res, findings.analyze(res))
    assert corr.iterations < Params().max_iter
    assert all(0.0 <= s.score <= 1.0 and s.score >= s.prior for s in corr.scores.values())


def test_no_findings_means_no_campaigns():
    res = scenario()
    corr = correlate(res, [])
    assert corr.campaigns == [] and all(s.score == 0.0 for s in corr.scores.values())


def test_isolated_finding_is_not_inflated():
    res = scenario()
    f = [Finding("masq_name", "medium", "x", "e", "T1036.005", 950, "updater.exe")]
    corr = correlate(res, f)
    assert corr.scores["proc:950"].prior == pytest.approx(SEVERITY_WEIGHT["medium"])
    assert corr.scores["proc:950"].score == pytest.approx(0.30, abs=0.01)  # no echo inflation (tiny residual: the graph has one long cycle)
    assert corr.campaigns == []                       # 0.3 < threshold: one weak lead is not a campaign


def test_inconsistent_order_lowers_consistency():
    ps = T("windows.pslist.PsList", [
        {"PID": 1, "PPID": 0, "ImageFileName": "a.exe", "CreateTime": "2026-01-01T10:00:00"},
        {"PID": 2, "PPID": 1, "ImageFileName": "b.exe", "CreateTime": "2026-01-01T10:05:00"},
    ])
    f = [Finding("x", "critical", "p", "e", "T1490", 1, "a"),   # impact (late stage) but created first
         Finding("y", "critical", "p", "e", "T1059.001", 2, "b")]  # execution (early stage) created later
    c = correlate({ps.plugin: ps}, f).campaigns[0]
    assert c.consistency == 0.0


def test_findings_without_pid_or_process_do_not_crash():
    corr = correlate({}, [Finding("x", "high", "p", "e", "T1055", None, ""),
                          Finding("y", "high", "p", "e", "T1055", 77, "ghost.exe")])
    assert corr.unattached == 1 and "proc:77" in corr.scores


def test_graph_links_command_line_ip_to_network_endpoint():
    g = build_graph(scenario())
    nbrs = set(g.neighbours("net:8.8.4.4"))
    assert {"proc:900", "proc:950"} <= nbrs           # cross-artifact join: netscan row + cmdline quote
    assert g.nodes["proc:801"].created is not None


def test_private_ips_are_not_nodes():
    t = T("windows.cmdline.CmdLine", [{"PID": 5, "Process": "x", "Args": "x 10.0.0.5 192.168.1.1 127.0.0.1"}])
    assert not [n for n in build_graph({t.plugin: t}).nodes if n.startswith("net:")]


def test_tactic_lookup_falls_back_to_parent():
    assert tactic_of("T1059.001") == "execution" and tactic_of("T1055.012") == "defense-evasion"
    assert tactic_of("T9999") is None and tactic_of("") is None


def test_propagate_is_deterministic():
    res = scenario()
    g = build_graph(res)
    prior = {"proc:801": 0.6}
    a = propagate(g, prior, Params())[0]
    b = propagate(g, prior, Params())[0]
    assert a == b


def test_render_escapes_and_localises():
    res = scenario()
    corr = correlate(res, findings.analyze(res))
    for lang in ("en", "ar"):
        i18n.set_language(lang)
        html = chains_html(corr, i18n.tr)
        assert "#1" in html and "8.8.4.4" in html
    i18n.set_language("en")
    assert "<p>" in chains_html(None, i18n.tr)         # empty state renders a message, not an error
