#!/usr/bin/env python3
"""Preflight only; no OpenAI requests, no regeneration, no file mutation."""
import json
import os
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'scripts'))

def main():
    from midterm_extension import frozen_check
    selection=ROOT/'results/midterm/selection.json'
    ids_file=ROOT/'results/midterm/ids.txt'
    if not (selection.is_file() and ids_file.is_file()):
        raise SystemExit('No existen selection.json e ids.txt')
    s=json.loads(selection.read_text())
    ids=ids_file.read_text().splitlines()
    assert len(ids)==5 and len(set(ids))==5 and s['cases']==ids
    print('SELECCION: 5 IDs coinciden')
    print('MODELO:',s['model'])
    print('LIMITE:',s['context_byte_limit'],'bytes')
    print('API KEY:', 'CONFIGURADA' if os.getenv('OPENAI_API_KEY') else 'NO CONFIGURADA (no necesaria para auditar)')
    for vid in ids:
        root=ROOT/'runs/midterm/gpt'/vid
        if root.is_dir():
            good,note=frozen_check(root)
            print(vid,'INTENTO EXISTENTE', 'FROZEN OK' if good else 'INCOMPLETO/ERROR',note)
        else:
            print(vid,'SIN INTENTO')
    print('NO SE REALIZO NINGUNA LLAMADA API')

if __name__=='__main__': main()
