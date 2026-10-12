#!/usr/bin/env python3
"""Make ids.txt from the immutable selection; never silently overwrite a mismatch."""
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
folder=ROOT/'results/midterm'
selection=json.loads((folder/'selection.json').read_text())
ids=selection['cases']
if len(ids)!=5 or len(set(ids))!=5:
    raise SystemExit('Expected exactly five distinct IDs')
text='\n'.join(ids)+'\n'
file=folder/'ids.txt'
if file.exists() and file.read_text()!=text:
    raise SystemExit('ids.txt disagrees with selection.json; inspect before modifying')
if not file.exists():
    file.write_text(text)
print('Five frozen IDs:')
for vid in ids: print(' -',vid)
