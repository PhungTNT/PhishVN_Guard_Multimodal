#!/usr/bin/env python3
"""Reproducible server inference benchmark against user-provided, labeled URLs.

CSV columns: url,label ; label 1=confirmed phishing, 0=legitimate.
Only sends origins, never full paths/queries or secrets. Does not visit submitted sites.
"""
import argparse
import csv
import json
import math
import statistics
import time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


def sanitized_origin(value):
    parsed = urlsplit(value.strip())
    if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('URL must be http(s) without credentials')
    if not parsed.hostname.replace('-', '').replace('.', '').isalnum():
        raise ValueError('Invalid hostname')
    if parsed.port and parsed.port not in (80,443):
        raise ValueError('Non-standard port not supported')
    hostname = parsed.hostname.lower()
    if hostname in ('localhost',) or hostname.endswith(('.local','.internal','.invalid')):
        raise ValueError('Local address prohibited')
    return f'{parsed.scheme}://{hostname}/'


def score(records):
    usable=[r for r in records if r['prediction'] in (0,1)]
    tp=sum(r['label']==1 and r['prediction']==1 for r in usable)
    tn=sum(r['label']==0 and r['prediction']==0 for r in usable)
    fp=sum(r['label']==0 and r['prediction']==1 for r in usable)
    fn=sum(r['label']==1 and r['prediction']==0 for r in usable)
    precision=tp/(tp+fp) if tp+fp else None
    recall=tp/(tp+fn) if tp+fn else None
    f1=2*precision*recall/(precision+recall) if precision is not None and recall is not None and precision+recall else None
    # This is binary accuracy of server prediction, not validated probability/confidence.
    elapsed=[r['latency_ms'] for r in records if isinstance(r['latency_ms'],(int,float))]
    elapsed.sort()
    def percentile(q):
        if not elapsed: return None
        idx=math.ceil(q*len(elapsed))-1
        return round(elapsed[max(0,idx)],2)
    return dict(samples=len(records), evaluated=len(usable), errors=len(records)-len(usable),
        tp=tp,tn=tn,fp=fp,fn=fn,precision=precision,recall=recall,f1=f1,
        false_positive_rate=fp/(fp+tn) if fp+tn else None,
        latency_p50_ms=percentile(.50),latency_p95_ms=percentile(.95),
        latency_p99_ms=percentile(.99),
        latency_mean_ms=round(statistics.mean(elapsed),2) if elapsed else None,
        under_2000ms=sum(x<2000 for x in elapsed),
        benchmark_note='End-to-end HTTP API request timing; measures real model only if deployed server has trained model.')


def evaluate(base_url, rows, timeout):
    for row in rows:
        record=dict(url=row['url'],label=int(row['label']),prediction=None,latency_ms=None,error=None,model_version=None)
        start=time.perf_counter()
        try:
            url=sanitized_origin(row['url'])
            payload=json.dumps({'url':url}).encode('utf-8')
            req=Request(base_url+'/v1/public/analyze',payload,{'Content-Type':'application/json'},method='POST')
            with urlopen(req,timeout=timeout) as response:
                body=json.load(response)
            if not isinstance(body.get('is_phishing'),bool): raise ValueError('API result missing boolean is_phishing')
            record['prediction']=int(body['is_phishing'])
            record['model_version']=body.get('version')
        except (ValueError,TypeError,HTTPError,URLError,TimeoutError,OSError) as exc:
            record['error']=f'{type(exc).__name__}: {str(exc)[:160]}'
        record['latency_ms']=round((time.perf_counter()-start)*1000,2)
        yield record


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--csv',required=True,help='Your labeled CSV file with url,label columns')
    p.add_argument('--server',required=True,help='HTTPS server origin')
    p.add_argument('--out',default='evaluation/results',help='Output prefix (JSON+CSV)')
    p.add_argument('--limit',type=int,default=500)
    p.add_argument('--timeout',type=float,default=15)
    a=p.parse_args()
    if a.limit<1 or a.limit>10000 or a.timeout<=0: p.error('Invalid limit/timeout')
    server=urlsplit(a.server)
    if server.scheme!='https' or not server.hostname or server.path not in ('','/') or server.query or server.fragment:
        p.error('Provide deployed HTTPS server origin, without paths or query')
    with open(a.csv,encoding='utf-8-sig',newline='') as stream:
        reader=csv.DictReader(stream)
        if not {'url','label'}.issubset(reader.fieldnames or []): p.error('CSV must contain url,label headers')
        rows=[]
        for r in reader:
            if len(rows)>=a.limit:break
            if r['label'] not in ('0','1'):p.error('Every label must be 0 or 1')
            rows.append(r)
    if not rows:p.error('CSV contains no rows')
    records=list(evaluate(a.server.rstrip('/'),rows,a.timeout))
    result=score(records)
    result['server']=a.server
    result['input_csv']=str(a.csv)
    result['model_versions']=sorted({str(r['model_version']) for r in records if r['model_version'] is not None})
    target=Path(a.out);target.parent.mkdir(parents=True,exist_ok=True)
    (target.with_suffix('.json')).write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    with target.with_suffix('.csv').open('w',encoding='utf-8-sig',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=records[0].keys());writer.writeheader();writer.writerows(records)
    print(json.dumps(result,ensure_ascii=False,indent=2))
    print('Saved',target.with_suffix('.json'),'and',target.with_suffix('.csv'))

if __name__=='__main__':main()
