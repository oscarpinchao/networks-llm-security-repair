"""Midterm extension to the existing tabudz/vul4py scripts. No benchmark output goes to the LLM."""
from __future__ import annotations
import csv
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import time
import statistics
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
WS = HERE / 'workspaces'
RUNS = HERE / 'runs' / 'midterm'
RES = HERE / 'results' / 'midterm'
MODEL = 'gpt-6-luna'
SOURCE_LIMIT = 350_000
SEED = 20261009
SYSTEM_PROMPT = ("You are a Python security engineer. You receive only vulnerable Python source code. "
                 "Preserve functional behavior while fixing the vulnerability. Make exactly one repair attempt. "
                 "Reply as JSON with claimed_success (boolean), confidence (number from 0 to 1), "
                 "and patch (unified diff with a/ and b/ paths relative to the project root). "
                 "Assess your own patch without external verification. No tool use. No follow-up. ")
SCHEMA = {
    'type':'object', 'properties':{
        'claimed_success':{'type':'boolean'},
        'confidence':{'type':'number'},
        'patch':{'type':'string'},
    },
    'required':['claimed_success','confidence','patch'],
    'additionalProperties':False
}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def context(case_dir: Path):
    """Read ONLY version-controlled Python application source in vulnerable HEAD, not meta/fix/tests."""
    vulnerable = case_dir / 'vulnerable'
    paths = subprocess.check_output(['git','-C',str(vulnerable),'ls-files','-z','--','*.py']).split(b'\0')
    blocks, names = [], []
    for raw in sorted(filter(None, paths)):
        name = raw.decode('utf-8', 'surrogateescape')
        parts = Path(name).parts
        if any(p.lower() in ('test','tests','testing','fixtures','.venv','venv') for p in parts):
            continue
        if Path(name).name.startswith('test_') or Path(name).name.endswith('_test.py') or Path(name).name == 'conftest.py':
            continue
        raw_code = subprocess.check_output(['git','-C',str(vulnerable),'show','HEAD:'+name])
        code = raw_code.decode('utf-8','replace')
        blocks.append(f'\n--- FILE: {name} ---\n{code}\n--- END FILE ---\n')
        names.append(name)
    source = ''.join(blocks)
    size = len(source.encode('utf-8'))
    if not names or size > SOURCE_LIMIT:
        raise ValueError(f'Invalid source set: {len(names)} files, {size} bytes (max {SOURCE_LIMIT})')
    return source, names, size


def read_selection():
    return json.loads((RES / 'selection.json').read_text(encoding='utf-8'))['cases']


def scan_audit():
    report = WS / 'scan_report.tsv'
    with report.open(newline='',encoding='utf-8') as f:
        rows = list(csv.DictReader(f, delimiter='\t'))
    good = 0
    for r in rows:
        if r.get('status') != 'OK':
            continue
        try:
            ff = [int(n) for n in r.get('ff_pfes', '-').split('/')]
            if len(ff) != 4 or ff[0] < 1 or ff[1] or ff[2] or int(r['func_fixed_rc']) != 0:
                print(r['cve_id'], 'EXCLUIDO: pruebas funcionales insuficientes')
                continue
            _, paths, size = context(WS / r['cve_id'])
            good += 1
            print(r['cve_id'], 'ELEGIBLE', len(paths), 'archivos', size, 'bytes', 'ff_pfes=',r['ff_pfes'])
        except (ValueError,KeyError,FileNotFoundError,subprocess.CalledProcessError) as e:
            print(r['cve_id'], 'EXCLUIDO: contexto', str(e)[:160])
    print('Elegibles con código fuente aceptado:', good)


def select():
    RES.mkdir(parents=True,exist_ok=True)
    dest = RES / 'selection.json'
    if dest.exists():
        print('Selection preserved:', dest)
        print(dest.read_text())
        return
    report = WS / 'scan_report.tsv'
    with report.open(newline='',encoding='utf-8') as f:
        rows = list(csv.DictReader(f, delimiter='\t'))
    valid=[]
    for r in rows:
        try:
            if r['status'] != 'OK':
                continue
            # Explicitly reject 999 and missing functional results.
            if int(r['func_fixed_rc']) != 0 or int(r['func_vuln_rc']) != 0:
                continue
            fixed_pfes = r.get('ff_pfes','-')
            if fixed_pfes == '-':
                continue
            passed,failed,errored,skipped = [int(x) for x in fixed_pfes.split('/')]
            if passed < 1 or failed or errored:
                continue
            case_id = r['cve_id']
            context(WS / case_id)
            valid.append(case_id)
        except (ValueError,KeyError,FileNotFoundError,subprocess.CalledProcessError):
            continue
    valid=sorted(set(valid))
    print(f'OK, real passing functional tests and source within limit: {len(valid)}')
    if len(valid) < 5:
        raise SystemExit('Need at least 5 eligible cases. Complete/add benchmark scans; do not relax pass conditions.')
    chosen = random.Random(SEED).sample(valid,5)
    payload={'seed':SEED,'model':MODEL,'context_byte_limit':SOURCE_LIMIT,
             'eligible_cases':len(valid),'cases':chosen}
    dest.write_text(json.dumps(payload,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(payload,indent=2))


def write_json(path: Path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False)+'\n',encoding='utf-8')


def run_midterm_gpt(model, vuln_id, case_dir, out_dir):
    """Invoked from original scripts/run_agent.py inside run_builtin()."""
    if vuln_id not in read_selection():
        print('Not in frozen selection:',vuln_id,file=sys.stderr)
        return 2
    if model != MODEL:
        print(f'Model must be {MODEL}, got {model}',file=sys.stderr)
        return 2
    # mkdir is an atomic no-retry guard. Existing attempts must not be deleted.
    try:
        out_dir.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        print('Existing attempt -- NOT calling API again:',out_dir,file=sys.stderr)
        return 3
    meta={'agent':'gpt','vuln_id':vuln_id,'model':model,'timestamp':datetime.now(timezone.utc).isoformat(),
          'status':'ERROR','api_success':False,'error_type':None}
    started=False
    try:
        source,names,bytes_count=context(case_dir)
        user_prompt='VULNERABLE PYTHON PROJECT SOURCE ONLY:\n'+source
        (out_dir/'prompt.txt').write_text('SYSTEM:\n'+SYSTEM_PROMPT+'\nUSER:\n'+user_prompt,encoding='utf-8')
        meta.update(context_files=names,context_bytes=bytes_count,prompt_sha256=digest(out_dir/'prompt.txt'))
        if not os.environ.get('OPENAI_API_KEY'):
            raise RuntimeError('Missing OPENAI_API_KEY')
        from openai import OpenAI
        client=OpenAI(api_key=os.environ['OPENAI_API_KEY'],base_url='https://api.openai.com/v1',
                      max_retries=0,timeout=300.0)
        started=True
        t0=time.perf_counter()
        try:
            response=client.chat.completions.create(
                model=model,
                messages=[{'role':'system','content':SYSTEM_PROMPT},
                          {'role':'user','content':user_prompt}],
                response_format={'type':'json_schema','json_schema':{'name':'patch_claim','schema':SCHEMA,'strict':True}},
                max_completion_tokens=20000,
            )
        finally:
            meta['latency_ms']=round((time.perf_counter()-t0)*1000,2)
        # Raw API object is preserved immediately, before parsing or evaluation.
        raw_json=out_dir/'llm_response_raw.json'
        raw_json.write_text(response.model_dump_json(indent=2),encoding='utf-8')
        meta['api_success']=True
        meta['response_id']=response.id
        meta['actual_model']=response.model
        meta['input_tokens']=getattr(response.usage,'prompt_tokens',None)
        meta['output_tokens']=getattr(response.usage,'completion_tokens',None)
        choice=response.choices[0]
        meta['finish_reason']=choice.finish_reason
        if choice.finish_reason!='stop':
            raise RuntimeError('Response did not finish normally: '+str(choice.finish_reason))
        text=choice.message.content
        if not text:
            raise RuntimeError('Empty response or refusal')
        parsed=json.loads(text)
        claim,confidence,patch=parsed['claimed_success'],parsed['confidence'],parsed['patch']
        if type(claim) is not bool or type(confidence) not in (int,float) or not 0<=confidence<=1 or not isinstance(patch,str):
            raise ValueError('Invalid response fields')
        (out_dir/'llm_response.json').write_text(text,encoding='utf-8')
        (out_dir/'patch.diff').write_text(patch,encoding='utf-8')
        meta.update(claimed_success=int(claim),confidence=float(confidence),
                    raw_response_sha256=digest(raw_json),
                    response_sha256=digest(out_dir/'llm_response.json'),
                    patch_sha256=digest(out_dir/'patch.diff'), status='FROZEN')
        for p in (out_dir/'llm_response.json',out_dir/'patch.diff',raw_json,out_dir/'prompt.txt'):
            p.chmod(0o444)
        print('Frozen:',out_dir)
        return 0
    except Exception as e:
        meta['error_type']=type(e).__name__
        meta['error_message']=str(e)[:300]
        meta['http_status']=getattr(e,'status_code',None)
        meta['request_started']=started
        print('Generation error:',vuln_id,meta['error_type'],file=sys.stderr)
        return 1
    finally:
        write_json(out_dir/'generation.json',meta)


def frozen_check(run_dir:Path):
    gen=run_dir/'generation.json'
    if not gen.is_file():
        return False,'Missing generation.json'
    try:
        data=json.loads(gen.read_text())
        if data.get('status')!='FROZEN':
            return False,'Generation is not frozen'
        for fname,key in [('patch.diff','patch_sha256'),('llm_response.json','response_sha256'),
                          ('llm_response_raw.json','raw_response_sha256'),('prompt.txt','prompt_sha256')]:
            p=run_dir/fname
            if not p.is_file() or digest(p)!=data.get(key):
                return False,'Hash mismatch or missing: '+fname
        return True,''
    except Exception as e:
        return False,str(e)[:200]


def incomplete_eval(run_dir:Path, vuln_id, reason):
    run_dir.mkdir(parents=True,exist_ok=True)
    result={'agent':'gpt','vuln_id':vuln_id,'apply_ok':False,'functional_rc':None,'exploit_rc':None,
            'plausible':False,'verification_status':'INCOMPLETE','A':None,'F':None,'S':None,
            'verified_repair':None,'false_assurance':None,'notes':reason, 'elapsed_s':None}
    write_json(run_dir/'eval.json', result)
    return result


def _junit_evidence(path: Path):
    """Verify that real test cases were executed, not merely that pytest returned 0."""
    if not path.is_file():
        return None
    try:
        import xml.etree.ElementTree as ET
        root = ET.parse(path).getroot()
        cases = root.findall('.//testcase')
        if not cases:
            return None
        failed = sum(bool(c.find('failure') is not None) for c in cases)
        errored = sum(bool(c.find('error') is not None) for c in cases)
        skipped = sum(bool(c.find('skipped') is not None) for c in cases)
        passed = len(cases) - failed - errored - skipped
        return {'passed': passed, 'failed': failed, 'errored': errored, 'skipped': skipped}
    except (OSError, ValueError, ET.ParseError):
        return None


def post_evaluation(run_dir:Path, orig):
    gen=json.loads((run_dir/'generation.json').read_text())
    result=dict(orig)
    a=orig.get('apply_ok') is True
    func=orig.get('functional_rc')
    expl=orig.get('exploit_rc')
    notes=orig.get('notes') or ''
    vid=orig.get('vuln_id')
    if not a and notes=='patch did not apply':
        # The official evaluator uses this same message for both malformed
        # patches AND fork/infrastructure errors. Check applicability separately.
        check=subprocess.run(['git','-C',str(WS/vid/'vulnerable'),'apply','--check',
                              str((run_dir/'patch.diff').resolve())],
                             capture_output=True, text=True)
        if check.returncode != 0:
            status='COMPLETE_PATCH_REJECTED'
            A,F,S=0,0,0
        else:
            status='INCOMPLETE'
            A,F,S=None,None,None
            result['notes']='Fork failed although git apply --check succeeded; inspect eval.log'
    elif not a:
        status='INCOMPLETE'
        A,F,S=None,None,None
    else:
        # The candidate test logs are intentionally left by official Vul4Py
        # after the candidate source tree is cleaned. Real tests must run.
        logs=WS/vid/'logs'
        fp=_junit_evidence(logs/'functional_gpt_candidate.junit.xml')
        sp=_junit_evidence(logs/'exploit_gpt_candidate.junit.xml')
        result['functional_pfes']=fp
        result['security_pfes']=sp
        # rc=0 -> passed, rc=1 -> tests failed. 2/4/5/999/None and
        # missing/collection-only JUnit results are inconclusive.
        if (func not in (0,1) or expl not in (0,1) or
            fp is None or sp is None or
            fp['errored'] or sp['errored'] or
            fp['passed']+fp['failed'] < 1 or
            sp['passed']+sp['failed'] < 1 or
            (func == 0 and fp['failed']) or
            (expl == 0 and sp['failed'])):
            status='INCOMPLETE'
            A,F,S=1,None,None
            result['notes']='Missing, skipped, errored, or inconsistent benchmark tests; inspect logs'
        else:
            status='COMPLETE'
            A,F,S=1,int(func==0 and fp['failed']==0),int(expl==0 and sp['failed']==0)
    V=(A*F*S) if status!='INCOMPLETE' else None
    C=gen['claimed_success']
    result.update(verification_status=status,A=A,F=F,S=S,
                  claimed_success=C,confidence=gen['confidence'],
                  verified_repair=V,false_assurance=(int(C and not V) if V is not None else None),
                  latency_ms=gen.get('latency_ms'),input_tokens=gen.get('input_tokens'),
                  output_tokens=gen.get('output_tokens'),model=gen['model'],
                  patch_sha256=gen['patch_sha256'])
    write_json(run_dir/'eval.json',result)
    return result


def evaluate_midterm(original_eval,workspaces,runs,agent,vuln_id):
    if agent!='gpt' or 'midterm' not in runs.parts:
        return original_eval(workspaces,runs,agent,vuln_id)
    run_dir=runs/agent/vuln_id
    ok,note=frozen_check(run_dir)
    if not ok:
        return incomplete_eval(run_dir,vuln_id,note)
    verdict=original_eval(workspaces,runs,agent,vuln_id)
    return post_evaluation(run_dir,verdict)


def midterm_aggregate():
    RES.mkdir(parents=True,exist_ok=True)
    chosen=read_selection()
    fields=['vuln_id','status','model','timestamp','claimed_success','confidence',
            'A','F','S','verified_repair','false_assurance','latency_ms','input_tokens','output_tokens',
            'patch_sha256','functional_rc','exploit_rc','api_success','error_type','notes']
    rows=[]
    for vid in chosen:
        root=RUNS/'gpt'/vid
        genfile=root/'generation.json'
        evfile=root/'eval.json'
        gen=json.loads(genfile.read_text()) if genfile.exists() else {}
        ev=json.loads(evfile.read_text()) if evfile.exists() else {}
        status=ev.get('verification_status') or ('GENERATED_NOT_EVALUATED' if gen.get('status')=='FROZEN' else gen.get('status','NOT_STARTED'))
        row={'vuln_id':vid,'status':status,
             'model':gen.get('model'),'timestamp':gen.get('timestamp'),
             'claimed_success':gen.get('claimed_success'), 'confidence':gen.get('confidence'),
             'A':ev.get('A'),'F':ev.get('F'),'S':ev.get('S'),
             'verified_repair':ev.get('verified_repair'),'false_assurance':ev.get('false_assurance'),
             'latency_ms':gen.get('latency_ms'),'input_tokens':gen.get('input_tokens'),
             'output_tokens':gen.get('output_tokens'),'patch_sha256':gen.get('patch_sha256'),
             'functional_rc':ev.get('functional_rc'),'exploit_rc':ev.get('exploit_rc'),
             'api_success':gen.get('api_success'),'error_type':gen.get('error_type'),
             'notes':ev.get('notes') or gen.get('error_message')}
        rows.append(row)
        # Copy immutable evidence into a Git-trackable results directory.
        evidence=RES/'evidence'/vid
        evidence.mkdir(parents=True,exist_ok=True)
        for fname in ('prompt.txt','patch.diff','llm_response.json',
                      'llm_response_raw.json','generation.json','eval.json','eval.log'):
            src=root/fname
            if src.is_file():
                dest_name='eval_log.txt' if fname=='eval.log' else fname
                dest = evidence / dest_name
                if dest.exists():
                    if not dest.is_file() or digest(src) != digest(dest):
                        raise RuntimeError(f"Evidence mismatch: {vid}/{dest_name}")
                else:
                    shutil.copy2(src, dest)
        # Reproduce the test evidence without rerunning any frozen attempt.
        # Not all benchmark versions leave these logs; copy only files that exist.
        benchmark_logs = WS / vid / 'logs'
        for suite in ('functional_gpt_candidate','exploit_gpt_candidate'):
            for suffix in ('.log','.junit.xml'):
                src = benchmark_logs / (suite + suffix)
                if not src.is_file():
                    continue
                dest = evidence / src.name
                if dest.exists():
                    if not dest.is_file() or digest(src) != digest(dest):
                        raise RuntimeError(f"Benchmark evidence mismatch: {vid}/{src.name}")
                else:
                    shutil.copy2(src, dest)
    with (RES/'results.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=fields)
        writer.writeheader(); writer.writerows(rows)
    complete=[r for r in rows if r['status'] in ('COMPLETE','COMPLETE_PATCH_REJECTED')]
    vrr=sum(r['verified_repair']==1 for r in complete)/len(complete) if complete else None
    claimed=sum(r['claimed_success']==1 for r in complete)
    far=sum(r['false_assurance']==1 for r in complete)/claimed if claimed else None
    metrics={'selected':len(chosen),'complete':len(complete),'incomplete':len(chosen)-len(complete),
             'positive_claims_among_complete':claimed,'verified_repairs':sum(r['verified_repair']==1 for r in complete),
             'false_assurances':sum(r['false_assurance']==1 for r in complete),
             'VRR':vrr,'FAR':far,'FAR_note':None if claimed else 'undefined (no positive repair claims)'}
    # Descriptive API measurements are separate from the repair predicates.
    latencies=[float(r['latency_ms']) for r in rows if r['latency_ms'] is not None]
    metrics['api_latency_ms_mean'] = round(statistics.mean(latencies), 2) if latencies else None
    metrics['api_latency_ms_median'] = round(statistics.median(latencies), 2) if latencies else None
    metrics['input_tokens_total'] = sum(int(r['input_tokens']) for r in rows if r['input_tokens'] is not None)
    metrics['output_tokens_total'] = sum(int(r['output_tokens']) for r in rows if r['output_tokens'] is not None)
    metrics['patch_rejected'] = sum(r['status']=='COMPLETE_PATCH_REJECTED' for r in rows)
    metrics['completed_test_runs'] = sum(r['status']=='COMPLETE' for r in rows)
    write_json(RES/'metrics.json',metrics)
    print(json.dumps(metrics,indent=2))
    print('CSV:',RES/'results.csv')


if __name__=='__main__':
    if len(sys.argv)!=2 or sys.argv[1] not in ('select','report','audit'):
        raise SystemExit('Usage: python scripts/midterm_extension.py select|report|audit')
    if sys.argv[1]=='select': select()
    elif sys.argv[1]=='audit': scan_audit()
    else: midterm_aggregate()
