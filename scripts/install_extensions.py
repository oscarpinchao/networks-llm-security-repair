"""Patch the existing official Vul4Py scripts with guarded, idempotent hooks.
Run from repository root: python scripts/install_extensions.py
"""
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
FILES={
    'run_agent.py':(
        '    meta = load_meta(case_dir)\n',
        '    if agent == "gpt" and "midterm" in out_dir.parts:\n        from midterm_extension import run_midterm_gpt\n        return run_midterm_gpt(model, vuln_id, case_dir, out_dir)\n'
    ),
    'evaluate.py':(
        'def main():\n',
        '_original_evaluate_one = evaluate_one\n'
        'def evaluate_one(workspaces, runs, agent, vuln_id):\n'
        '    from midterm_extension import evaluate_midterm\n'
        '    return evaluate_midterm(_original_evaluate_one, workspaces, runs, agent, vuln_id)\n\n'
    ),
    'aggregate_results.py':(
        'def main():\n',
        '    import sys\n'
        '    if "--midterm" in sys.argv:\n'
        '        sys.argv.remove("--midterm")\n'
        '        from midterm_extension import midterm_aggregate\n'
        '        midterm_aggregate()\n'
        '        return\n'
    )
}

def main():
    for name,(anchor,addition) in FILES.items():
        path=ROOT/'scripts'/name
        text=path.read_text(encoding='utf-8')
        if addition in text:
            print('Already modified:',name)
            continue
        if text.count(anchor)!=1:
            raise RuntimeError(f'Unexpected upstream format in {name}: anchor occurs {text.count(anchor)} times; STOP, inspect the file')
        # For run_agent.py, the anchor appears also in other functions? strict count enforced.
        changed=text.replace(anchor, (addition+anchor) if name=="evaluate.py" else (anchor+addition),1)
        path.write_text(changed,encoding='utf-8')
        print('Modified:',name)

if __name__=='__main__': main()
