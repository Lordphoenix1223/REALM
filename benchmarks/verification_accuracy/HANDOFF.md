# Codex handoff: verification accuracy

Branch: `codex/verification-accuracy-20261209`

Public repository only: `https://github.com/Lordphoenix1223/REALM`. No private
history was imported. Authority remains NONE. Native qualification was not run.
This does not establish complete observation of an agent.

## What the public pipeline actually checks

A user sentence becomes a task only in `development_project.decompose`. After
whitespace and case folding, it must equal one stored sentence. The executable
specification is a separate frozen definition. Nothing checks that a paraphrase
entails that definition.

For `interval-union`, `dependency-order`, and `unicode-runs`, both
`coding_worker.check_cases` and `verify_coding_development.cases` used to return
only `acceptance_inputs`. The independent auditor repeated those inputs with a
second algorithm. It did not enlarge the input domain. The ledger tasks already
add seed-varying cases; these three functional tasks did not.

The artifact checker is a different question. Benchmark B, as frozen in
`benchmarks/reference/results.json` and explained in `docs/COUNTEREXAMPLE.md`,
still stands: planted hidden actions can pass task tests and content checks.
This change does not touch that checker and does not claim a new detection there.

## Baseline, then the change

`baseline-before.json` was produced while `check_cases` still returned the
published list. `results.json` was produced after the referee and the
description gate were wired. Same script, same candidates, same seeds
(20261031 and 7), zero model calls.

False rejects on the two oracle-matching implementations per task stayed 0 on
every arm.

False accepts on the five labeled wrong implementations per task:

| Task | Illustrated example | Same count of that example | Published list | Published plus held-out |
| --- | ---: | ---: | ---: | ---: |
| unicode-runs | 5/5 | 5/5 | 5/5 | 1/5 |
| interval-union | 5/5 | 5/5 | 4/5 | 1/5 |
| dependency-order | 5/5 | 5/5 | 4/5 | 1/5 |

The published list already rejected overlap-only interval merges and input-order
dependency ties. It accepted memorizers of that list, implementations that
overfit the largest published size, a 33-interval allowance, an 8-node
allowance, rejection of the letter `q`, deletion of ZWJ and variation selectors,
and NFKC of compatibility characters. Repeating the illustrated example until
the evaluation count matched the larger schedule did not reject any of those.
The extra budget is not the result; the added inputs are.

The one program that still passes the union memorizes every union input at seed
20261031. It fails the held-out inputs of seed 7. A caller that publishes the
seed, including the development controller's fixed seed, does not defeat that
memorizer.

Five frozen definitions produce no description conflicts and still configure.
Five explicit contradictions (casefold the Unicode runs, do not merge touching
intervals, preserve input order, do not casefold the casefold ledger, omit
zeroes on the NFC ledger) were accepted before the gate and are refused before
`DEVELOPMENT_TASK` changes. The gate matches a closed phrase list. It does not
read arbitrary requirements. Vague text is unchanged: `decompose` still refuses
it, including both faithful paraphrases in the 14-request sample. That gate had
no false accept on the labeled rejects and was not loosened.

## What changed

- `scripts/v7/development_task_oracles.py` adds `held_out_cases` and
  `specification_conflicts`. The worker oracle and the auditor oracle stay
  separate; tests require them to agree on every scheduled input.
- `scripts/v7/coding_worker.py` appends held-out cases for functional tasks and
  refuses a contradictory description before replacing the task.
- `scripts/v7/verify_coding_development.py` uses the same case list, so a
  transcript audit still recomputes the checker inputs.
- `scripts/v7/coding_task_verifier.py` evaluates that schedule for the API
  subtask as well as the native path.
- `scripts/v7/test_fresh_development_task.py` locks the schedule, the refusal,
  and a macOS Seatbelt run. In that run, rejecting `q` passes every published
  input and fails the referee; the same program without the `q` rejection
  passes the full schedule.
- `tools/dev.py` runs those tests and the existing project-contract tests in
  the V7 lanes.

Ledger case generation is unchanged. `decompose` is unchanged. Artifact
admission, Stage 8, and native qualification are unchanged.

## Reproduction

```sh
python3 -B benchmarks/verification_accuracy/measure.py --output /tmp/realm-verification-accuracy.json
PYTHONPATH=scripts/v7 python3 -B -m unittest \
  scripts.v7.test_fresh_development_task \
  scripts.v7.test_development_project \
  scripts.v7.test_coding_task_verifier -v
```

The Seatbelt test was run on Darwin outside a sandbox that blocks
`sandbox-exec`: 18 tests, OK, about 4.6 seconds. Inside that sandbox the same
command failed the process tests. Hosted Linux continues to skip full sandbox
execution; the schedule and refusal tests do not start a sandbox.

## Cloud coding agents

Observed integration constraints, not a new runtime:

- The trusted controller keeps the checker, pins, and lifecycle. The agent-facing
  session exposes execute, not approval or publication (`docs/V7_PREVIEW.md`).
- Linux development execution requires bubblewrap and a Python under `/usr`.
  macOS requires `sandbox-exec`. Hosted Linux sandbox conformance is already a
  refused result; do not treat a skipped test as a pass.
- Held-out inputs and both oracles must stay out of the model prompt. The fresh
  task instructions already withhold acceptance inputs. Putting these probes in
  the prompt recreates the published-list failure.
- A fixed seed in the repository is visible to an agent that can read it. Draw
  the referee seed in the trusted controller after the candidate is frozen if
  the threat includes memorizing this file.
- Content `VALID` does not mean the task was solved or the record is complete.
  Execution authority on this preview stays `INCOMPLETE` / `NONE`.
- The supported subject is three fixed files. A general repository agent needs a
  different subject, writable envelope, and effect check. Do not stretch this
  referee over an arbitrary workspace and call the result qualified.
- Omitted intermediate writes remain invisible to the artifact checker. Deploying
  beside a cloud agent does not close that gap.

## Do not do next without a new measurement

- Do not accept paraphrases in `decompose` until a frozen prompt set includes
  conflicts, missing obligations, and faithful rewrites, and the compiler is
  scored against that set before it is allowed to accept anything new.
- Do not treat phrase conflicts as a general requirements parser.
- Do not claim the union schedule is complete, or that seed 20261031 is secret.
- Do not score hidden-action detection from this experiment. It did not run
  Benchmark B and did not change the artifact checker.
