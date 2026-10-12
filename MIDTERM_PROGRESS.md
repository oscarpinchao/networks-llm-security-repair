# Midterm Checkpoint: Measuring False Assurance

## Objective
Evaluate whether an LLM's reported vulnerability repair
success agrees with independent Vul4Py verification.

## Environment
- AWS EC2: Amazon Linux 2023
- Python 3.12 virtual environment
- Git and Vul4Py
- OpenAI API: gpt-6-luna

## Implemented Workflow
1. Configure the EC2 environment.
2. Prepare and validate Vul4Py cases.
3. Freeze the experimental selection and protocol.
4. Collect vulnerable Python source code.
5. Request a structured repair from the LLM.
6. Preserve the response and SHA-256 hashes.
7. Evaluate the patch independently.
8. Calculate repair and false-assurance indicators.

## First Attempt: CVE-2023-6681
- Model confidence: 0.94
- Input tokens: 102844
- Output tokens: 1089
- Latency: 10834.54 ms
- API generation: successful
- Patch application: failed
- Verification status: COMPLETE_PATCH_REJECTED
- Verified repair: 0
- False assurance: 1

## Diagnosis
Git reported "corrupt patch at line 16".
The unified diff declared 13 new lines but contained 12.
A separately corrected diagnostic copy passed
git apply --check.

This did not demonstrate functional or security correctness.
The original result remains unchanged.

## Current Progress
Two repair attempts have been evaluated.
Both original patches were rejected.
The remaining three cases are pending.

The five-case final metrics are not yet available.
