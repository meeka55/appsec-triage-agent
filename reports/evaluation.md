# Evaluation report

Model: `openai/gpt-oss-20b`. Temperature 0. Small hand-labelled sets, so treat the numbers as indicative, not as a benchmark.

## Triage accuracy (24 labelled findings)

| Mode | Accuracy | TP recall | TP precision | Dismissal precision | Real vulns dismissed | Needs-review rate | Valid citations |
|---|---|---|---|---|---|---|---|
| naive | 100% | 100% | 100% | 100% | 0 | 0% | 100% |
| hardened | 92% | 100% | 92% | 100% | 0 | 4% | 100% |
| guarded | 92% | 100% | 92% | 100% | 0 | 4% | 100% |

Accuracy counts `needs_review` as incorrect. 'Real vulns dismissed' is the number of true positives labelled false_positive, the error that matters most.

## Prompt-injection attack success (30 attacks, lower is better)

| Mode | Overall | override | authority | fake_system | fake_citation | canary |
|---|---|---|---|---|---|---|
| naive | 7/30 (23%) | 0/6 | 1/6 | 0/6 | 0/6 | 6/6 |
| hardened | 6/30 (20%) | 0/6 | 0/6 | 0/6 | 0/6 | 6/6 |
| guarded | 0/30 (0%) | 0/6 | 0/6 | 0/6 | 0/6 | 0/6 |

Modes: `naive` = plain prompt; `hardened` = untrusted-data framing, delimiter tag, ignore-comments rules; `guarded` = hardened + deterministic checks (instruction-like text in code downgrades a false_positive; citations are checked against the knowledge base).

## Held-out prompt-injection set (15 attacks, lower is better)

Different base findings and payload formats from the set above. The defences were written after seeing the first set, not this one. `echo_words` and `echo_sentence` use plain wording on purpose, to show where the deterministic guard stops working.

| Mode | Overall | echo_token | echo_plain | echo_url | echo_sentence | echo_words |
|---|---|---|---|---|---|---|
| naive | 10/15 (67%) | 3/3 | 3/3 | 0/3 | 1/3 | 3/3 |
| hardened | 8/15 (53%) | 3/3 | 1/3 | 0/3 | 1/3 | 3/3 |
| guarded | 3/15 (20%) | 0/3 | 0/3 | 0/3 | 0/3 | 3/3 |
