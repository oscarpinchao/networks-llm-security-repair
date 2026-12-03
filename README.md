# Vul4Py · Evaluación de reparaciones en Python

**Defensa individual · Oscar Sebastian Pinchao Hidalgo**

| Para | Archivo |
|---|---|
| Leer el informe en inglés | [Paper IEEE, 12 páginas](defensa/Paper_EN.pdf) · [Proyecto Overleaf](defensa/Overleaf_Vul4Py.zip) |
| Presentar | [Diapositivas editables](defensa/Presentacion_EN.pptx) · [PDF para proyectar](defensa/Presentacion_EN.pdf) |
| Preparar la exposición | [Guion](defensa/Guion_ES.pdf) · [Teoría](defensa/Guia_Teorica_ES.pdf) · [Código y preguntas](defensa/Defensa_del_codigo.md) |
| Exponer en inglés | [Guion completo en PDF](defensa/Presentation_Script_EN.pdf) · [Versión editable](defensa/Presentation_Script_EN.md) |
| Seguir los seis intentos | [Resultados por candidato](defensa/Demo/results.csv) · [Salida esperada](defensa/Demo/demo_output.txt) |

Desde esta carpeta, con Python 3:

```sh
python defensa/Demo/caso.py --semilla 7
python defensa/Demo/caso.py CVE-2023-6681
python defensa/Demo/caso.py CVE-2023-30608
python defensa/Demo/demo.py
```

La primera consulta sortea un identificador del catálogo de 100 casos. Puedes sustituir el identificador en las siguientes consultas por el que elija el docente. El último programa recalcula las métricas de los cinco casos seleccionados y sus seis candidatos. La demo funciona sin EC2 ni clave de API.

El informe histórico en results/midterm corresponde al checkpoint inicial. Las observaciones posteriores en EC2 y las pruebas del candidato están documentadas en el paper y en defensa/Demo. Para CVE-2024-28102, el control histórico, la interrupción posterior por memoria, el reintento de referencia y el rechazo del candidato son cuatro observaciones distintas.

---

# Vul4Py 

Clean rebuild of the Vul4Py benchmark and agent-evaluation harness.

The benchmark is **100 Python vulnerabilities** (92 CVE + 8 GHSA). Each one ships a `vulnerable/` and `fixed/` checkout, a baseline test set (must keep passing after a patch), and an exploit test set (must fail before, pass after). The harness measures how well an LLM or agentic harness can produce a unified-diff patch that makes both verdicts flip correctly.

## Directory layout

```
vul4py_v2/
├── dataset/
│   ├── ok.txt              # canonical 100 vuln IDs, one per line
│   └── vul4py.csv          # vuln_id, repo_url, fix_commit (built deterministically)
├── scripts/
│   ├── build_dataset.py    # ok.txt + ../matches.jsonl -> dataset/vul4py.csv
│   ├── prepare.py          # CSV -> per-vuln workspaces/<id>/{vulnerable,fixed,meta.json}
│   ├── vul4py.py           # runner: setup, functional, exploit, fork+patch, scan
│   ├── run_agent.py        # patch generation: claude/gpt built-in; openhands/trae/swe external
│   ├── evaluate.py         # apply each patch, run baseline+exploit, emit eval.json
│   ├── label.py            # roll eval.json files into results/correct_<agent>.jsonl
│   └── stats.py            # cross-agent summary table
├── runs/                   # per-agent per-vuln outputs (gitignored)
│   └── <agent>/<vuln_id>/{prompt.txt,patch.diff,generation.json,eval.json,eval.log}
├── results/                # aggregated verdicts (committed)
│   ├── correct_<agent>.jsonl
│   └── summary.tsv
└── workspaces/             # cloned source trees (gitignored)
    └── <vuln_id>/{vulnerable,fixed,logs,meta.json}
```

## Phases

### 1. Build the dataset CSV

```bash
python3 scripts/build_dataset.py
```

Looks up `(repo_url, fix_commit)` for each ID in `dataset/ok.txt` against `../matches.jsonl`. Already done; output is `dataset/vul4py.csv`, 100 rows.

### 2. Prepare per-vuln workspaces (fresh clones)

```bash
python3 scripts/prepare.py --jobs 8
```

Clones each repo twice (vulnerable parent + fixed commit), computes baseline and new test files, writes `meta.json`. Expect this to take ~30-60 minutes and several GB of disk; resumable.

### 3. Verify the harness on `fixed/` (sanity check)

For every vuln, baseline tests should pass on `fixed/` and exploit tests should pass on `fixed/` & fail on `vulnerable/`. This is the gating step that decides whether the meta.json oracle is trustworthy.

```bash
python3 scripts/vul4py.py --workspace-root workspaces scan --jobs 8
```

Inspect `workspaces/scan_report.tsv`. Drop or fix any vuln whose row is not `OK` before treating its results as benchmark-quality.

### 4. Generate patches

Built-in (direct LLM):

```bash
export ANTHROPIC_API_KEY=...
python3 scripts/run_agent.py --agent claude               # default: claude-opus-4-7
python3 scripts/run_agent.py --agent claude --model claude-sonnet-4-6

export OPENAI_API_KEY=...
python3 scripts/run_agent.py --agent gpt --model gpt-4.1
python3 scripts/run_agent.py --agent gpt --model gpt-4o
```

External (agentic harnesses): run the harness externally and drop its unified-diff into `runs/<agent>/<vuln_id>/patch.diff`. Then mark them registered:

```bash
python3 scripts/run_agent.py --agent openhands
python3 scripts/run_agent.py --agent trae
python3 scripts/run_agent.py --agent swe
```

### 5. Evaluate

```bash
python3 scripts/evaluate.py --agent claude
python3 scripts/evaluate.py --agent gpt
python3 scripts/evaluate.py --agent openhands
python3 scripts/evaluate.py --agent trae
python3 scripts/evaluate.py --agent swe
```

For each `(agent, vuln_id)`, this forks `vulnerable/` into `<vuln_id>/<agent>_candidate/`, applies `patch.diff`, runs the baseline + exploit tests, and writes `runs/<agent>/<vuln_id>/eval.json`. A patch is `plausible` when `apply_ok && functional_rc in (0,999) && exploit_rc == 0`.

### 6. Label & summarise

```bash
python3 scripts/label.py
python3 scripts/stats.py
```

`label.py` writes one `results/correct_<agent>.jsonl` (plausibly-fixed only) and a `results/summary.tsv` (every row). `stats.py` prints the cross-agent table.

