from evaluation.evaluate_server import sanitized_origin, score
import pytest


def test_origin_drops_sensitive_path():
    assert sanitized_origin('https://Example.com/login?token=secret#x')=='https://example.com/'


def test_origin_rejects_credentials():
    with pytest.raises(ValueError):sanitized_origin('https://user:pass@example.com/')


def test_scoring():
    records=[{'label':1,'prediction':1,'latency_ms':100},
             {'label':1,'prediction':0,'latency_ms':200},
             {'label':0,'prediction':0,'latency_ms':300},
             {'label':0,'prediction':1,'latency_ms':400}]
    r=score(records)
    assert (r['tp'],r['tn'],r['fp'],r['fn'])==(1,1,1,1)
    assert r['precision']==0.5 and r['recall']==0.5 and r['f1']==0.5
    assert r['latency_p95_ms']==400


def test_score_handles_empty():
    r=score([])
    assert r['samples']==0 and r['latency_p95_ms'] is None
