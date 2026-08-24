from socagent.model import Alert, Enrichment
from socagent.pipeline import run_batch


def _pair(id, key_ip, **kw):
    sev = kw.pop("severity", "medium")
    enr = kw.pop("enr", Enrichment())
    return (Alert(id=id, rule="r", severity=sev, source_ip=key_ip), enr)


def test_dedupe_collapses_same_key():
    batch = [_pair("a1", "1.1.1.1"), _pair("a2", "1.1.1.1"), _pair("a3", "2.2.2.2")]
    report = run_batch(batch)
    assert report.duplicates_collapsed == 1
    assert len(report.results) == 2


def test_dedupe_merges_to_worst_enrichment():
    # one duplicate carries an IOC hit -> merged alert must not be auto-closed
    batch = [
        _pair("a1", "1.1.1.1", severity="low",
              enr=Enrichment(source_is_known_good=True, asset_criticality=3)),
        _pair("a2", "1.1.1.1", severity="low", enr=Enrichment(ioc_hits=2)),
    ]
    report = run_batch(batch)
    assert report.auto_closed == 0   # the IOC signal survived the merge


def test_metrics_sum_correctly():
    batch = [
        _pair("tp", "9.9.9.9", severity="critical",
              enr=Enrichment(ioc_hits=3, asset_criticality=0, source_is_known_bad=True)),
        _pair("fp", "8.8.8.8", severity="low",
              enr=Enrichment(source_is_known_good=True, asset_criticality=3)),
        _pair("ab", "7.7.7.7", severity="medium", enr=Enrichment(ioc_hits=1)),
    ]
    r = run_batch(batch)
    assert r.escalated == 1 and r.auto_closed == 1 and r.abstained == 1
    assert abs(r.abstain_rate - 1/3) < 1e-9


def test_abstain_rate_is_reported():
    batch = [_pair("x", "1.1.1.1", enr=Enrichment())]
    assert run_batch(batch).abstain_rate == 1.0
