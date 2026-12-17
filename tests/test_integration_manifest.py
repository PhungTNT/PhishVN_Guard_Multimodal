import csv
from pathlib import Path
from integration.validate_dataset import inspect_manifest


def make_manifest(tmp_path: Path, **change):
    (tmp_path/'a.html').write_text('<html></html>')
    (tmp_path/'a.png').write_bytes(b'pngdata')
    row=dict(sample_id='id1',url='https://example.com/',label='legitimate',split='train',dom_path='a.html',screenshot_path='a.png',observed_at='2026-01-01T10:00:00Z')
    row.update(change)
    path=tmp_path/'manifest.csv'
    with path.open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=row);writer.writeheader();writer.writerow(row)
    return path


def test_valid(tmp_path):
    assert inspect_manifest(make_manifest(tmp_path),tmp_path)['ok']


def test_missing_dom(tmp_path):
    assert not inspect_manifest(make_manifest(tmp_path,dom_path='missing.html'),tmp_path)['ok']


def test_escape(tmp_path):
    assert any('escapes data root' in e for e in inspect_manifest(make_manifest(tmp_path,screenshot_path='../other.png'),tmp_path)['errors'])


def test_invalid_label(tmp_path):
    assert not inspect_manifest(make_manifest(tmp_path,label='unknown'),tmp_path)['ok']


def test_duplicate_host_across_splits(tmp_path):
    path=make_manifest(tmp_path)
    with path.open('a',newline='') as f:
        csv.writer(f).writerow(['id2','https://example.com/login','phishing','test','a.html','a.png','2026-01-02T10:00:00Z'])
    assert any('hostname leakage' in e for e in inspect_manifest(path,tmp_path)['errors'])
