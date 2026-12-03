# Vul4Py | English presentation script

## Before class

Open the extracted project folder containing README.md in VS Code. Open scripts/run_eval.py, scripts/midterm_extension.py and defensa/Demo/evidence/6681_midterm.json. Run python defensa/Demo/demo.py once. Check that coverage is 5 / 6 and completed-attempt VRR is 0 / 5. If Windows uses py -3, use that prefix throughout. Clear the terminal with cls. Open Presentacion_EN.pptx on slide 1. Keep the slides PDF as a backup. The live walkthrough reads saved evidence and recalculates metrics offline.

## 0:00–1:15 | Slide 1 | From candidate generation to verified repair

SHOW the title. Look at the audience before advancing.

Good morning. My name is Oscar Sebastian Pinchao Hidalgo. In one of my experiments, a model claimed it had repaired a vulnerability and reported a confidence of 0.94. When I checked its answer, Git rejected the patch before any tests could run. That gave me a concrete question: what evidence would justify calling a repair successful?

I studied five Python vulnerabilities from Vul4Py on Amazon EC2. For each candidate, I asked three questions. Could I apply the change? Did the patched program pass its functional tests? And did independent security evidence support the repair? I’ll show you where those questions led to different outcomes.

## 1:15–3:30 | Slide 2 | Where did the request fail?

POINT from Browser to EC2 Python, then to API service and back to EC2 files.

There are two connections in this diagram. I used my browser to access the EC2 terminal through EC2 Instance Connect. A Python process on the instance then used the SDK to send the case context to the model API over HTTPS. The response came back to that process, which saved the proposed change as a patch file.

For case 30608, my first attempt failed while Python was importing the OpenAI package. That happened locally, before the program could send the generation request. After switching to the project’s virtual environment, I received HTTP 400. This time the request had reached the API, and the response explained that the model did not accept temperature zero. With temperature set to one, generation succeeded.

One detail mattered for the experiment: the runner could exit with code zero even when its own summary reported an error. I checked the per-case result and the actual patch artifact before counting a candidate. Now let’s look at what Git could do with the files that were generated.

## 3:30–6:00 | Slide 3 | One of six candidates applied

POINT to 6681 and then 30608. Switch to VS Code. In scripts/run_eval.py, press Ctrl+G and enter 106. Show lines 106, 118, 122 and 129. Return to the slides.

I selected five cases and had six candidates because case 6681 had two distinct submissions. Both were rejected. For case 4340, Git reported a corrupt patch at line 18. For 6176, it found no valid patch in the input. For 28102, it reported a corrupt patch at line 13. Only the candidate for 30608 applied to an isolated copy.

Here is the decision in the evaluator. At line 106, it checks whether the Git command returned zero. A successful return sets applied to true. The fallback mechanism has another return-code check at line 118. At line 122 the evaluator handles a candidate that still has not applied. Line 129 records apply_ok as true on the successful path.

That gives me one applicable candidate out of six attempts, or about 16.7 percent. At the case level, one of five cases had an applicable candidate, or 20 percent. The difference comes from counting the second submission for 6681.

## 6:00–8:20 | Slide 4 | What the functional suite established

SHOW 427 and 428. Switch to the terminal and run python defensa/Demo/caso.py CVE-2023-30608. Point to functional: pass and security: unknown. Return to slide 4.

For the candidate that applied, the vulnerable baseline recorded 427 passing tests. The model-patched copy recorded 428. Both runs had three expected failures. I compared the JUnit XML files and found one extra occurrence of a lexer test in the patched run. Its definition appeared in both source trees I inspected. The records establish the difference in collection; they do not establish its cause.

This command reads the saved result from the project. We can see that application succeeded and the functional run passed. The independent security outcome for this candidate is still unknown. That is why this attempt remains open. A passing functional suite answers an important question about behavior, while the security claim still needs its own evidence.

## 8:20–10:50 | Slide 5 | Two claims contradicted by Git rejection

RUN python defensa/Demo/caso.py CVE-2023-6681. Open defensa/Demo/evidence/6681_midterm.json. Point to claimed_success, confidence, apply_ok, functional_rc and false_assurance. Return to the slides.

Here we have two submissions for the same case. The digest prefixes on the slide differ, so we can distinguish the two patch artifacts. In both submissions the model claimed success with confidence 0.94. Git rejected both before testing.

This JSON is the record for the midterm attempt. Claimed success is one. Confidence is 0.94. Apply OK is false. The functional return code is null because that stage never ran. The evaluator recorded false assurance because the model made a positive claim and the application evidence contradicted it.

The runner’s generation status and the model’s repair claim are different fields. For the other four candidates, the recorded claim is unknown. That matters when I calculate the final rates.

## 10:50–13:00 | Slide 6 | Verified repairs and the open result

RUN python defensa/Demo/demo.py. Point to the last five lines. Return to slide 6 for the conclusion. Leave up to two minutes for an interruption or a random case.

Five of six attempts reached a conclusive outcome. Every one of those five ended with a patch rejection. That gives verification coverage of five out of six. Among those five completed attempts, there were zero verified repairs, so the completed-attempt verified repair rate was zero out of five.

I also recorded two false assurances among two documented positive claims. Both came from the same vulnerability, so this small sample cannot tell us how often the model makes false claims in general.

The most informative next step would be to finish independent security verification for case 30608. It is the only candidate that applied and passed its functional suite. If it eventually qualifies, one of the five cases will have a verified repair. If it fails, the count will remain zero. Thank you. I have the repository open and can walk through a case or a decision in the evaluator.

## 13:00–15:00 | If the professor takes over

Random case: Run python defensa/Demo/caso.py, or append the identifier the professor chooses. Say: This command looks up the case in the 100-entry catalog, displays its reference commit and checks the saved results. Five cases belong to my final evaluation. For an unselected case, I can show its catalog entry; a fresh evaluation would require preparing its environment and collecting new evidence.

Transport: SSH uses TCP. A typical connection begins with SYN, SYN-ACK and ACK. My application logs show an HTTPS request and response for the model call. I did not capture packets or record the negotiated HTTP version.

More eligible cases: I would group exclusions by cause, retry the recoverable groups and keep the same eligibility criteria. For 28102 the kernel reported an out-of-memory kill. After adding swap, the reference version passed 123 functional tests. The generated candidate was a separate artifact and was rejected at line 13.

Metrics code: Open scripts/midterm_extension.py. Lines 306–310 calculate the per-attempt verdict. Lines 387–389 aggregate the completed-attempt repair rate and the false-assurance rate. Explain which observations belong in each denominator.

If time runs short: skip the random draw unless requested. Keep the 6681 JSON, the 30608 open verdict and the distinction between 0/5 and 5/6.
