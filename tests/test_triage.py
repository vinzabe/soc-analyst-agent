"""The safety invariant is the most important test: never auto-close a TP signal."""
from socagent.model import Alert, Disposition, Enrichment
from socagent.triage import triage


def _alert(**kw):
    base = dict(id="a1", rule="r", severity="medium")
    base.update(kw)
    return Alert(**base)


def test_ioc_hit_never_auto_closed():
    a = _alert(severity="low", raw_score=0.1)
    r = triage(a, Enrichment(ioc_hits=2))
    assert r.disposition is not Disposition.FALSE_POSITIVE


def test_known_bad_source_never_auto_closed():
    r = triage(_alert(severity="low"), Enrichment(source_is_known_bad=True))
    assert r.disposition is not Disposition.FALSE_POSITIVE


def test_prior_tp_never_auto_closed():
    r = triage(_alert(severity="low"), Enrichment(prior_true_positives=3))
    assert r.disposition is not Disposition.FALSE_POSITIVE


def test_strong_evidence_escalates():
    a = _alert(severity="critical", raw_score=0.9)
    r = triage(a, Enrichment(ioc_hits=3, asset_criticality=0,
                             source_is_known_bad=True))
    assert r.disposition is Disposition.TRUE_POSITIVE


def test_clear_benign_auto_closed():
    a = _alert(severity="low", raw_score=0.05)
    r = triage(a, Enrichment(asset_criticality=3, source_is_known_good=True))
    assert r.disposition is Disposition.FALSE_POSITIVE


def test_weak_tp_signal_abstains_not_escalate_not_close():
    # an IOC hit but low severity/score -> not conclusive either way -> ABSTAIN
    a = _alert(severity="low", raw_score=0.2)
    r = triage(a, Enrichment(ioc_hits=1))
    assert r.disposition is Disposition.ABSTAIN
    assert any("not conclusive" in x for x in r.rationale)


def test_no_evidence_abstains():
    r = triage(_alert(severity="medium", raw_score=0.5), Enrichment())
    assert r.disposition is Disposition.ABSTAIN


def test_confidence_bounded():
    for sev in ("low", "medium", "high", "critical"):
        r = triage(_alert(severity=sev, raw_score=0.5), Enrichment(ioc_hits=1))
        assert 0.0 <= r.confidence <= 1.0
