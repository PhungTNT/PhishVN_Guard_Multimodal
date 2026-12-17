#!/usr/bin/env python3
"""Set actual HTTPS Render origin in the Chrome extension, avoiding localhost and placeholders.
Run: python configure_extension.py https://YOUR-ACTUAL-SERVICE.onrender.com
"""
import json, re, sys
from pathlib import Path
from urllib.parse import urlsplit
if len(sys.argv)!=2:
    sys.exit('Usage: python configure_extension.py https://your-real-render-service.onrender.com')
origin=sys.argv[1].strip().rstrip('/')
p=urlsplit(origin)
if p.scheme!='https' or not p.hostname or p.username or p.password or p.query or p.fragment or p.path or not re.fullmatch(r'[a-zA-Z0-9.-]+',p.hostname):
    sys.exit('ERROR: provide HTTPS origin only, no path/query/credentials')
if p.hostname.endswith('.invalid') or p.hostname in ('example.com','localhost','127.0.0.1'):
    sys.exit('ERROR: use an actual deployed HTTPS origin')
root=Path(__file__).resolve().parent
background=root/'extension/background.js'; text=background.read_text('utf8')
text,n=re.subn(r'const API_ORIGIN = "[^"]+";', 'const API_ORIGIN = '+json.dumps(origin)+';',text,count=1)
if n!=1: sys.exit('ERROR: API_ORIGIN not found')
background.write_text(text,'utf8')
manifest=root/'extension/manifest.json'; doc=json.loads(manifest.read_text('utf8'))
doc['host_permissions']=[origin+'/*']
manifest.write_text(json.dumps(doc,ensure_ascii=False,indent=2)+'\n','utf8')
print('SUCCESS: extension now targets',origin)
