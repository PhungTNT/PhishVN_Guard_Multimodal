#!/usr/bin/env python3
"""Check release before publishing; exit nonzero on failure."""
import json, pathlib, subprocess, sys
root=pathlib.Path(__file__).resolve().parent
manifest=json.loads((root/'extension/manifest.json').read_text(encoding='utf-8'))
background=(root/'extension/background.js').read_text(encoding='utf-8')
if manifest.get('manifest_version')!=3 or 'background.js' not in manifest.get('background',{}).get('service_worker',''):
    sys.exit('ERROR: invalid MV3 background config')
api=background.split('const API_ORIGIN = ')[1].split(';',1)[0]
if 'api-not-configured.invalid' in api:
    print('WARNING: HTTPS API not configured. Deploy Render and run configure_extension.py before distributing.')
if '127.0.0.1' in background or 'localhost' in background:
    sys.exit('ERROR: localhost reference in background.js')
# Validate *real* local media assets before Chrome Load unpacked.
for size, rel in manifest.get('icons', {}).items():
    if not (root/'extension'/rel).is_file():
        sys.exit(f'ERROR: manifest icon missing ({size}): {rel}')
for size, rel in manifest.get('action', {}).get('default_icon', {}).items():
    if not (root/'extension'/rel).is_file():
        sys.exit(f'ERROR: action icon missing ({size}): {rel}')
for mascot in ('welcome','safe','suspicious','phishing'):
    rel=f'extension/assets/mascots/mascot_{mascot}.png'
    if not (root/rel).is_file():
        sys.exit('ERROR: original chicken mascot missing: '+rel)
import shutil
if shutil.which('node'):
    for file in ('extension/background.js','extension/popup.js','extension/auto_status.js','web/site.js'):
        if subprocess.run(['node','--check',str(root/file)],capture_output=True).returncode:
            sys.exit('ERROR: JS syntax '+file)
else:
    print('NOTICE: node not found in PATH, skipping JS syntax check.')
res=subprocess.run([sys.executable,'-m','pytest','-q'],cwd=root)
sys.exit(res.returncode)
