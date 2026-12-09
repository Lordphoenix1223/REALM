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

The four items above describe the state after `8921fd7`. The later commits on
this branch are measured separately below. `baseline-before.json` and
`results.json` remain the record of the first comparison. Do not regenerate
them: `measure.py` now follows the domain generator, so a new run is a
different schedule.

## Generalized mechanism

Commits after the first comparison:

- `0466847` replaces the task-specific held-out literals with
  `scripts/v7/specification_schedule.py`. The same generator covers string,
  interval, graph, and ledger domains. `held_out_cases` delegates to it.
  Boundary values, seeded metamorphic inputs, mutations, and random inputs are
  selected from the declared limits. Expected outputs stay in the oracles.
- `1c12b03` writes `referee-seed.json` in the referee directory at mode `0600`
  and stops passing `--seed 20261031` from the development controller. The
  candidate directory is not that directory. `result.json` still contains the
  seed because the auditor reads it.
- `8447803` replaces the exact-sentence gate with a closed slot check:
  accept when run-length behavior, a summarize API, and a JSON CLI are all
  present and no contradiction or quality word is present; clarify when one of
  those is missing; refuse a destructive request, network or socket permission,
  protected-file restore, or a casefold instruction that is not the exact
  exception "do not casefold".

`benchmarks/verification_accuracy/generalized-results.json` is the one scored
run of `generalized_eval.py` against commit `8447803`. The scheduler and
classifier were not edited after the counts. Model calls: 0. Fifty-four specs.
Fifty-four correct implementations and 270 labeled rejects (widened limit,
tightened limit, bool/None treated as empty, wrong relation, memorizer of
public seed 0). False rejects were 0/54 on every arm.

False accepts:

| Arm | Budget | False accepts | Candidate calls | Seconds |
| --- | --- | ---: | ---: | ---: |
| Ordinary random | 1 input | 192/270 | 324 | 0.005 |
| Equal-budget random | 16 | 99/270 | 2959 | 0.038 |
| Boundary | 16 | 0/270 | 2594 | 0.044 |
| Mutation | 16 | 102/270 | 3203 | 0.038 |
| Metamorphic relations, no interpreter | 16 | 204/270 | 8498 | 0.059 |
| Public-seed examples | 16 | 153/270 | 3801 | 0.048 |
| REALM mix with a private seed | 16 | 0/270 | 2581 | 0.031 |

Equal-budget random and the public-seed examples witnessed a too-wide limit on
0/54 tasks. Boundary inputs and the REALM mix witnessed all five reject classes
on 54/54. The metamorphic arm's witness counts exceed its detections: a wrong
program can satisfy reversal or concatenation while disagreeing with the
interpreter. Call counts are short-circuit counts. The 16-input arms each
scheduled 864 inputs. The seconds are in-process time, not sandbox time.

The three original memorizers of seed 20261031 each miss the schedule of a
fresh 128-bit seed: 19 of 26 unicode inputs, 17 of 27 interval inputs, and 23
of 27 dependency inputs were absent from the memorized set. Those seeds are in
the JSON so the run can be replayed. A candidate that reads the published
record, or that repairs itself after seeing a failed case, is outside this
result.

Request gate, scored with labels frozen in the eval script:

- Development sample: 14/14 decisions matched, including accept, refuse, and
  clarify. This is the sample the slot list was written from.
- Held-out: 3/5 faithful paraphrases accepted. "RLE" and "collapse repeats"
  were clarified rather than accepted. 5/5 contradictions rejected. 3/4
  ambiguous requests clarified. "Add a terminal tool for Unicode runs." was
  refused. False accepts on the held-out set: 0. The sentence that both
  casefolds and "does not casefold" was rejected because it contains
  "casefold" and not the exact exception "do not casefold", not because the
  gate parsed two conflicting instructions.

`runtime-effects.json` is not part of the functional counts. On Darwin, a
write followed by a restore left the original bytes, while a 0.5 ms poll saw
the foreign bytes 12 times and kqueue reported one write note. A tight
write/restore loop was also observed by a spinning poller in this run (193
samples); that does not show a miss. A directory write note fired for a file
that was created and unlinked, and the final listing was empty. A poll that
sleeps can miss a write that starts and ends between samples. None of this
changes artifact admission or Benchmark B. Functional correctness and this
effect observation stay separate. Authority remains NONE.

## Reproduction of the later measurement

```sh
python3 -B benchmarks/verification_accuracy/generalized_eval.py \
  --output /tmp/realm-generalized-verification.json
python3 -B benchmarks/verification_accuracy/runtime_effects.py \
  --output /tmp/realm-runtime-effects.json
PYTHONPATH=scripts/v7 python3 -B -m unittest \
  test_fresh_development_task test_development_project test_coding_task_verifier -v
```

The eval draws new private seeds on every run, so `/tmp` output will not match
`generalized-results.json` byte for byte. The committed JSON is the scored
run. The Seatbelt tests need a Darwin host that allows `sandbox-exec`.

## Still unresolved

- The generator is not a proof that every wrong program fails. The 54 specs and
  five mutant families were written by hand and scored once.
- The request gate covers one supported sentence. Unseen synonyms are not
  understood.
- The private seed defeats a non-adaptive memorizer. It does not defeat an
  agent that can read the referee record or adapt after a failed case.
- Hidden-effect evidence here is a local kqueue/poll experiment. It is not
  wired into the artifact checker and it is not complete observation.
- Linux bubblewrap execution of the new schedule was not run. Hosted Linux
  sandbox conformance remains a refused result.
