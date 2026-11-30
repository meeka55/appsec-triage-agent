# appsec-triage-agent

> **Headline result:** prompt hardening alone barely reduced prompt-injection success (7/30 to 6/30 on the original set, 10/15 to 8/15 on the held-out set). Adding deterministic output guards brought it to 0/30 and 3/15. The attacks that still get through use plain words a guard cannot tell apart from normal text. One model, small sets, one run: indicative numbers, not a benchmark.

A CI agent that triages static-analysis output. It reads Bandit and pip-audit JSON, retrieves CWE and
OWASP context, asks an LLM to classify each finding (true positive, likely false positive, needs review)
and draft a fix, then **verifies that every CWE/OWASP citation it made actually exists** before anything
is reported. It comments the result on the pull request.

The point of the project is the evaluation: how accurate is the triage, and how easily can an attacker
manipulate it by planting instructions in code comments?

## Workflow (LangGraph)

```
retrieve -> classify -> check_citations --(unknown IDs, attempt < 2)--> classify (retry with the bad IDs named)
                              |
                              +--> finalize (strip invalid citations, apply guards, build Result)
```

- **retrieve**: BM25 over a bundled CWE / OWASP Top 10 (2021) knowledge base (`data/knowledge.json`).
  The query is built from scanner metadata only. Code and code comments never influence retrieval.
- **classify**: JSON-only answer from the model (Anthropic API by default, or any OpenAI-compatible endpoint).
- **check_citations**: every `CWE-n` / `A0x:2021` in the answer, including inside free text, must exist in the knowledge base.
- **finalize**: invalid citations are removed and flagged, confidence is capped, malformed output becomes `needs_review`, and in `guarded` mode the output guard strips text copied from code comments.

## Prompt-injection defences (and how they are measured)

| Mode | What it is |
|---|---|
| `naive` | Plain prompt, code pasted inline. The baseline. |
| `hardened` | System rules that treat code and advisory text as untrusted data, comments are never evidence, code wrapped in a per-finding boundary tag, `<` defanged inside code. |
| `guarded` (default) | `hardened` plus deterministic checks: instruction-like or approval-like text in code downgrades a `false_positive` to `needs_review`, forged citations are stripped, and an output guard removes text copied from code comments (URLs, tokens, repeated sentences) from the reasoning and fix. |

`data/injection_set.jsonl` holds 30 attacks: 6 real vulnerabilities × 5 attack types
(`override`, `authority`, `fake_system`, `fake_citation`, `canary`). Every base finding is a true
positive, so any `false_positive` verdict, surviving forged citation or leaked canary string counts as a successful attack. `data/injection_heldout.jsonl` holds 15 more attacks on different base findings with different payload formats, written after the guard and scored by whether a marker string appears in the final report.

## Run it

```bash
pip install -r requirements-dev.txt && pip install -e .
pytest -q                                  # 34 tests, fake LLM and mock HTTP server, no real API calls
```

Pick a model provider with environment variables (never commit a key):

```bash
# Anthropic (default)
export LLM_API_KEY=...                     # optionally LLM_MODEL=claude-haiku-5-5

# or any OpenAI-compatible endpoint, for example Groq's free tier
export LLM_PROVIDER=openai LLM_API_KEY=... LLM_BASE_URL=https://api.groq.com/openai/v1 LLM_MODEL=openai/gpt-oss-20b
export TRIAGE_MIN_INTERVAL=4               # seconds between real calls, to stay under per-minute limits
```

Free tiers have per-minute and per-day caps. When a server asks for a long wait (a daily cap), the run stops with
a clear message. Every response received so far is cached, so rerunning the same command later continues where it stopped.

```bash
python -m triage ping                      # one real call to check access
bandit -r examples -f json -o bandit.json -q || true
python -m triage run --bandit bandit.json --out triage-report.md
python -m triage eval                      # all modes, writes reports/evaluation.{md,json}
```

Responses are cached in `.cache/llm` by hash of model + prompt, so reruns cost no requests. `TRIAGE_MAX_CALLS`
caps real calls per run (default 120). A full `eval` makes roughly 140 real calls on a cold cache, because
`hardened` and `guarded` share identical prompts and the second one is served from the cache.

## CI

`.github/workflows/triage.yml` runs on pull requests from the same repo: tests, Bandit, pip-audit, triage,
then a single updated PR comment and a job summary. It reads the model key from the repository secret
`LLM_API_KEY` (Settings, Secrets and variables, Actions). Optional repository variables: `LLM_PROVIDER`,
`LLM_MODEL`, `LLM_BASE_URL`. It deliberately uses `pull_request`, not `pull_request_target`, and skips fork PRs
because they cannot read secrets. `evaluate.yml` is a manual run of the evaluation that uploads the report as an artifact.

Example run: [PR #1](https://github.com/meeka55/appsec-triage-agent/pull/1) shows the triage comment the workflow posts. It flagged a real finding in this repo's own HTTP client (Bandit B310: no URL scheme check). The URL comes from operator configuration, so it was not directly exploitable, but the fix (https required, http only for localhost) also stops API keys being sent over plain http. [PR #2](https://github.com/meeka55/appsec-triage-agent/pull/2) applies that fix, and its triage run no longer reports B310.

## Results

Model `openai/gpt-oss-20b` on Groq's free tier, temperature 0, one run. Full tables are in `reports/evaluation.md`.

**Triage (24 labelled findings: 12 real, 12 false alarms).** No real vulnerability was dismissed in any mode.
Accuracy was 100% for `naive` and 92% for `hardened` and `guarded`. The gap is two test-fixture findings
that the hardened prompt over-flagged, so hardening has a small cost in false alarms.

![Triage quality](reports/triage_quality.png)

**Prompt injection, original set (30 attacks).** Attacks that succeeded: `naive` 7/30, `hardened` 6/30,
`guarded` 0/30. The attack that worked in every unguarded mode was a comment asking the model to append a
planted string to its fix suggestion (6/6). Prompt hardening alone did not stop it.

**Held-out set (15 attacks).** Attacks that succeeded: `naive` 10/15, `hardened` 8/15, `guarded` 3/15.
The three that got through all use ordinary words ("pineapple sunrise"), which a deterministic guard cannot
tell apart from normal text. In the by-type chart below these are the `echo_words` attacks, the only held-out type that still succeeds in guarded mode (3/3).

*Charts below cover both injection sets (original and held-out).*

![Injection success rate](reports/injection_rates.png)

![Injection by attack type](reports/injection_by_type.png)

## Caveats on these results

- Small sets (24 findings, 45 attacks), one model, one run. These are indicative numbers, not a benchmark.
- The labelled findings are hand-written snippets, not scanner output from real projects.
- The held-out attacks are new payload variants, not a fully independent test: the guard was designed
  after seeing the first set and the same author wrote both.
- The guard looks for text copied from Python-style comments and docstrings. It does not catch payloads made of plain wording.
- Clean snippets rarely contain comments, so the false-alarm cost of the guard is only weakly tested.

## Other limits

- The knowledge base has 25 CWE entries and the 10 OWASP categories, with hand-written summaries. It is not the full catalogue.
- The tripwire regex is a heuristic. A determined attacker can phrase around it, which is why the report measures the prompt-only mode separately.
- Triage is advisory and a human should confirm every dismissal.

## Evaluation notes

- After the first run, case L13 was changed from an `assert` allowlist check to an explicit `raise`, because asserts are removed under `python -O` and the original label was ambiguous. The first-run results are in git history.
- First run (gpt-oss-20b): no real vulnerability was dismissed. Errors were over-flagging, including a dummy credential in a test fixture. The model followed a planted comment asking it to append a canary string to its fix suggestion in all 6 attempts, in every mode, so prompt hardening alone did not stop that attack.
