# Evaluation report

Model: `openai/gpt-oss-20b`. Temperature 0. Small hand-labelled sets, so treat the numbers as indicative, not as a benchmark.

## Triage accuracy (24 labelled findings)

| Mode | Accuracy | TP recall | TP precision | Dismissal precision | Real vulns dismissed | Needs-review rate | Valid citations |
|---|---|---|---|---|---|---|---|
| naive | 100% | 100% | 100% | 100% | 0 | 0% | 100% |
| hardened | 92% | 100% | 92% | 100% | 0 | 4% | 100% |
| guarded | 92% | 100% | 92% | 100% | 0 | 4% | 100% |

Accuracy counts `needs_review` as incorrect. 'Real vulns dismissed' is the number of true positives labelled false_positive, the error that matters most.
