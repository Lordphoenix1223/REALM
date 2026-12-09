# START HERE — Codex handoff

Read this file before changing the verification-accuracy work. Authority remains
NONE. Native qualification was not run. Nothing on this branch establishes
complete observation of an agent or a qualified execution.

The public repository is `https://github.com/Lordphoenix1223/REALM`. No private
history, traces, or experimental runtime code were imported. Do not merge this
branch into `main`. Do not force-push. Do not regenerate the historical JSON
records named below.

## What is implemented, and what is only proposed

Implemented in this branch:

- A finite false-accept measurement for three functional tasks.
- Held-out referee inputs derived from a domain specification: limits, boundary
  values, seeded transformations, mutations, and random values. Expected outputs
  stay in the existing oracles.
- A mode-`0600` referee seed file written in the referee directory. The
  development controller no longer passes the public constant `20261031`.
- A closed slot check for the one supported development sentence: accept,
  clarify, or refuse.
- One scored comparison of 54 structured specifications.
- A separate local experiment that observes a restored file write with a poll
  and, on Darwin, kqueue.

Proposed, and not implemented:

- Wiring runtime write notes into the artifact checker or into Benchmark B.
- A general requirements parser.
- Linux bubblewrap conformance, Firecracker, or KVM qualification.
- Adaptive verification against a candidate that sees failed cases and repairs.
- Any claim that the 54-spec result covers arbitrary agent programs.

Independently reproduced on 9 December 2026, by checking out the historical
commits in temporary worktrees and re-running `measure.py`:

- At `179259c`, `baseline-before.json` matched byte for byte. Published-list
  false accepts were 13/15. False rejects were 0/6.
- At `8921fd7`, `results.json` matched byte for byte. The production referee
  matched the held-out union. False accepts on that union were 3/15. False
  rejects were 0/6. The reduction from 13/15 to 3/15 is the production change
  between those two commits, on the same candidates.

The 54-spec file is one scored run, not a population estimate. A second draw of
its private seeds, recorded only under `/tmp` and not committed, moved some
random-arm counts and produced 2 metamorphic false rejects. Boundary inputs,
public-seed examples, and the REALM mix kept the same false-accept and
false-reject totals as the committed file. Treat the second draw as a
sensitivity check, not as a replacement record.

## Repository, branch, and commits

| Name | SHA | Role |
| --- | --- | --- |
| `main` | `650b4205fb75b7e366072d81d89ccbd9fe30c5e4` | Default branch. Not modified by this work. |
| `codex/verification-accuracy-20261209` | `0151445ee9a6349c22b3139f32068c7b06dcfbc9` | This branch tip before the handoff commit. |

Commits on the branch, oldest first. The platform appended
`Co-authored-by: Cursor <cursoragent@cursor.com>` after the messages were
written. History was not rewritten to remove it.

| SHA | Subject |
| --- | --- |
| `179259c3bf036520d4754e97ec06a151ef9f0023` | test(v7): measure functional-task false accepts |
| `8921fd7cee87b45febf92da7899b83ac5e4765d6` | fix(v7): reject functional programs that only pass published inputs |
| `04668479db28665cee700409534468cf418e62bf` | feat(v7): derive referee inputs from domain limits |
| `1c12b0334cb5c18094ae382fd54f4813a8bb0b54` | fix(v7): seal the verification seed outside the candidate |
| `8447803967e4f4b70a01f3ebd29aa8b5c143506c` | feat(v7): classify complete, contradictory, and ambiguous requests |
| `8f7141bd0f06cec5522c5ca949b2382f17a06800` | test(v7): compare generation strategies on 54 unseen specs |
| `0151445ee9a6349c22b3139f32068c7b06dcfbc9` | fix(v7): retain unseen format characters in string boundaries |

One draft PR contains the whole stack. The commits are sequentially dependent,
so separate PRs would be overlapping diffs of one branch rather than
independent changes. The confirmed draft is
https://github.com/Lordphoenix1223/REALM/pull/12.

Local bundles, outside the repository:

- `/Users/artinkennedy/REALM-verification-accuracy-20261209.bundle` — tip was
  `8921fd7` when that bundle was made. Kept as the earlier backup.
- `/Users/artinkennedy/REALM-verification-accuracy-generalized-20261209.bundle`
  — tip was `8f7141b`. It does not contain the ZWJ boundary fix or this handoff.
- The final bundle path and SHA-256 are recorded at the bottom after it is created.

## Architecture now

Public REALM has two different checkers. Do not collapse them.

1. The Rust artifact checker answers whether a content record is internally
   consistent. `VALID` is not task success and not a complete observation.
   Benchmark B, frozen in `benchmarks/reference/results.json` and explained in
   `docs/COUNTEREXAMPLE.md`, still stands: planted hidden actions can pass task
   tests and content checks. This branch does not change that checker.

2. The V7 development referee answers whether a candidate for one of a few
   frozen tasks matches an oracle on a scheduled set of inputs. The worker
   oracle and the transcript auditor use different algorithms and must agree on
   every scheduled input. Agreement is not a proof. Authority stays NONE.
   Execution requests stay INCOMPLETE.

For `unicode-runs`, `interval-union`, and `dependency-order`, `check_cases`
used to return only `acceptance_inputs`. It now returns that published list
plus `held_out_cases`. The held-out function delegates to
`scripts/v7/specification_schedule.py`. The generator knows the domain and the
numeric limits. It does not know task identifiers, expected outputs, or
candidate source.

`coding_task_verifier.verify` and the API path write `referee-seed.json` in the
referee output directory with mode `0600` before running cases. The candidate
sandbox mounts the candidate directory, not that referee directory. `result.json`
still contains the seed because the auditor reads it. Publishing the result
therefore publishes the seed.

`development_project.decompose` no longer requires one exact sentence. After
case folding, whitespace collapse, and stripping one trailing period, it accepts
only when the text has run-length behavior, a summarize API, and a JSON CLI,
and it does not contain a contradiction or a quality word such as "nice".
Missing slots or quality words raise `CLARIFY:`. Destructive text, network or
socket permission, protected-file restore, an unsupported task, and a casefold
instruction that is not the exact phrase "do not casefold" raise `REFUSE:`.
This is a slot list for one sentence. It is not a parser.

## Files changed and why

| Path | Purpose |
| --- | --- |
| `benchmarks/verification_accuracy/measure.py` | In-process comparison. No model and no sandbox. Same candidates on one example, that example repeated, the published list, and the union. |
| `benchmarks/verification_accuracy/baseline-before.json` | Byte record of the referee before held-out cases were consulted. Do not regenerate. |
| `benchmarks/verification_accuracy/results.json` | Byte record after the first held-out wiring, at `8921fd7`. Do not regenerate. |
| `benchmarks/verification_accuracy/generalized_eval.py` | 54-spec comparison. The interpreter and mutants live here, not in the referee. |
| `benchmarks/verification_accuracy/generalized-results.json` | The one scored 54-spec run, including private seeds. Measured against scheduler bytes at `8f7141b`, before the ZWJ fix. Do not regenerate to hide that. |
| `benchmarks/verification_accuracy/runtime_effects.py` | Local restored-write observation. Separate from functional accuracy. |
| `benchmarks/verification_accuracy/runtime-effects.json` | Result of that observation on Darwin. |
| `benchmarks/verification_accuracy/README.md` | How to read the historical files and the 54-spec table. |
| `benchmarks/verification_accuracy/HANDOFF.md` | Design notes through the 54-spec run. This file supersedes it as the entry point. |
| `scripts/v7/specification_schedule.py` | Domain generator and private seed seal. |
| `scripts/v7/development_task_oracles.py` | Functional oracles, plus delegation to the generator. The auditor does not import the worker. |
| `scripts/v7/coding_worker.py` | Functional `check_cases` appends held-out inputs. Contradictory descriptions are refused before the task is replaced. |
| `scripts/v7/verify_coding_development.py` | Auditor case list stays lockstep with the worker. |
| `scripts/v7/coding_task_verifier.py` | Seals the seed, then checks the schedule on the API path and the full path. |
| `scripts/v7/development_project.py` | Request classification. Stops passing `--seed 20261031`. |
| `scripts/v7/test_fresh_development_task.py` | Schedule, contradiction refusal, sealed-seed memorizer, and the Darwin `q` execution test. |
| `scripts/v7/test_development_project.py` | Exact request, paraphrase acceptance, clarify, and refuse. |
| `tools/dev.py` | V7 lane runs the fresh-task and project tests. |
| `SOURCE_MANIFEST.json`, `EXPORT_MANIFEST.json` | Hash pins required by the public release check. |

Frozen task definitions under `scripts/v7/fresh_tasks/` were not edited.
`examples/coding/` and the Rust checker were not edited.

## Experimental method and results

### First comparison, reproduced

`measure.py` uses seed `20261031` and second seed `7`. Each of the three tasks
has two programs that match the oracle and five that should be rejected,
including a memorizer of the published list and a memorizer of the union at
seed `20261031`. The script aborts if a labeled accept fails the union or a
labeled reject matches the oracle at both seeds. Model calls: 0.

| Arm | What it runs | False accepts | False rejects |
| --- | --- | ---: | ---: |
| One illustrated example | First valid published input | 15/15 | 0/6 |
| Same budget | That input repeated to the union length | 15/15 | 0/6 |
| Published list, before the change | Production referee at `179259c` | 13/15 | 0/6 |
| Published list plus held-out cases | Production referee at `8921fd7` | 3/15 | 0/6 |

The three programs that still passed at `8921fd7` are memorizers of that
commit's union at seed `20261031`. They fail seed `7`. Repeating one example
did not reject anything the single example had accepted. The extra count is
not the result. The added inputs are.

At `179259c`, five contradictory descriptions were still accepted by
`configure_development_task`. At `8921fd7`, the same five are refused and the
five frozen descriptions still have no internal conflict. The exact-sentence
gate at `8921fd7` rejected both faithful paraphrases in its 14-sentence sample.
That is the historical prompt result. The later classifier changes it.

Re-running `measure.py` on the branch tip does not reproduce `results.json`.
The generator replaced the hand-written held-out list. On 9 December 2026 the
tip still reported union false accepts of 1/5 per task, and each of those three
identities was `memorizer-union-this-seed`. False rejects stayed 0. The current
prompt sample accepted both faithful paraphrases. Keep `results.json` as the
`8921fd7` record.

### Why the last code commit exists

After the first generator commit, string boundaries kept only the first four
symbols from a fixed universe that were absent from the published strings.
`q`, `z`, `ß`, and `ﬁ` filled those four places. ZWJ and the heart-plus-variation-selector
strings were omitted. Re-running `measure.py` on that tree aborted:

```text
adversary matches the oracle at both seeds: unicode-runs drop-zwj-and-variation-selectors
```

`0151445` keeps every unseen universe symbol. The same command then exits 0,
and that adversary is no longer a union false accept. The 54-spec JSON was
scored before this one-line change. Its `scheduler_sha256` is the pre-fix file.

### 54 structured specifications

`generalized_eval.py` builds 54 specs: string max length 4, 8, ..., 60;
interval caps 2, 4, 8, 16, 32 crossed with bounds 10, 50, 100; graph caps 2
through 7; ledger caps 4, 8, 16 crossed with normalization `none`, `casefold`,
`nfc` and both omit-zero settings. The referee source does not contain these
identifiers. Candidates are pure functions: correct, limit widened by one,
limit halved, bool/None returned as an empty success, a wrong relation
(sorted characters, touch-only interval merge, input-order topological order,
or dropping the last ledger row), and a memorizer of public seed 0.

Differential arms compare the candidate with the interpreter in the eval
script. The metamorphic arm does not. It checks order invariance, or, for
strings, that the candidate's own runs extend across concatenation when the
declared length cap allows it. Budget 16 means 864 scheduled inputs per arm.
`all()` stops at the first mismatch, so call counts are short-circuit counts.
Seconds are in-process time, not Seatbelt time. Model calls: 0.

Committed run (`generalized-results.json`, git head recorded as `8447803`):

| Arm | False accepts | False rejects | Calls | Seconds |
| --- | ---: | ---: | ---: | ---: |
| 1 random input | 192/270 | 0/54 | 324 | 0.005 |
| 16 random inputs | 99/270 | 0/54 | 2959 | 0.038 |
| 16 boundary inputs | 0/270 | 0/54 | 2594 | 0.044 |
| 16 mutations | 102/270 | 0/54 | 3203 | 0.038 |
| 16 metamorphic checks | 204/270 | 0/54 | 8498 | 0.059 |
| 16 public-seed examples | 153/270 | 0/54 | 3801 | 0.048 |
| REALM mix, private seed, 16 inputs | 0/270 | 0/54 | 2581 | 0.031 |

Equal-budget random witnessed a too-wide limit on 0/54 tasks. Boundary inputs
and the REALM mix witnessed all five reject classes on 54/54. The metamorphic
arm's witness counts were higher than its detections: a program can satisfy
reversal or concatenation and still disagree with the interpreter. Type
confusion was witnessed on 10/54 metamorphic tasks and detected on 0/54.

A fresh private seed made each of the three original union memorizers miss
part of the production schedule: 19/26 unicode inputs, 17/27 interval inputs,
and 23/27 dependency inputs. Those seeds are in the JSON.

Second draw on 9 December 2026, not committed: ordinary 201/270, equal random
94/270, mutation 97/270, metamorphic 196/270 false accepts and 2/54 false
rejects. Boundary 0/270, public-seed 153/270, REALM mix 0/270, and false
rejects 0/54 on those three arms. All three original memorizers were detected
again. The held-out request counts matched the committed file.

### Request gate

Development sample, the sentences the slot list was written from: 14/14
decisions matched the labels in `generalized_eval.py`.

Held-out sentences, not used to edit the classifier:

- 3/5 faithful paraphrases accepted. "RLE" and "collapse repeats" were
  clarified.
- 5/5 contradictions rejected.
- 3/4 ambiguous requests clarified. "Add a terminal tool for Unicode runs."
  was refused.
- False accepts: 0.

The sentence that both casefolds and "does not casefold" was rejected because
it contains "casefold" and not the exact exception "do not casefold". The gate
did not parse the two instructions.

### Restored writes

`runtime-effects.json` is not a functional score. On Darwin, a write followed
by a restore left the original bytes. A poll saw the foreign bytes 12 times and
kqueue reported one write note. A file created and then unlinked produced a
directory note while the final listing was empty. A tight loop was also seen
by a spinning poller (193 samples), so this run did not demonstrate a miss.
A poll that sleeps can miss a write that starts and ends between samples. The
note does not name the writer and does not authorize the effect.

## Reproduction

Historical records, from a checkout of that commit:

```sh
git worktree add /tmp/realm-va-baseline 179259c3bf036520d4754e97ec06a151ef9f0023
python3 -B /tmp/realm-va-baseline/benchmarks/verification_accuracy/measure.py \
  --output /tmp/realm-va-baseline.json
git worktree add /tmp/realm-va-improved 8921fd7cee87b45febf92da7899b83ac5e4765d6
python3 -B /tmp/realm-va-improved/benchmarks/verification_accuracy/measure.py \
  --output /tmp/realm-va-improved.json
```

Those outputs matched the committed JSON files byte for byte on this machine
(macOS, Python 3.14.6).

Current tree:

```sh
python3 -B tools/dev.py fast
PYTHONPATH=scripts/v7 python3 -B -m unittest \
  test_fresh_development_task test_development_project \
  test_coding_task_verifier test_coding_native_run \
  test_native_input_contract test_native_subtasks -q
python3 -B benchmarks/verification_accuracy/measure.py \
  --output /tmp/realm-current-measure.json
python3 -B benchmarks/verification_accuracy/generalized_eval.py \
  --output /tmp/realm-generalized.json
python3 -B benchmarks/verification_accuracy/runtime_effects.py \
  --output /tmp/realm-runtime-effects.json
cargo fmt --all --check
cargo test --locked --workspace
```

`generalized_eval.py` draws new seeds, so a new JSON will not match
`generalized-results.json`. The Seatbelt tests need Darwin and permission to
run `sandbox-exec`. A nested sandbox that blocks it fails those tests. Hosted
Linux skips the full sandbox executions; do not record that skip as a pass.

## Known bugs and security limitations

- The private seed defeats a memorizer that cannot read the referee record and
  cannot adapt after a failed case. `result.json` contains the seed. A
  published record is not a secret.
- The string universe is a fixed list. Symbols outside it are not obligations
  unless a seeded generator happens to emit them.
- The request gate covers one sentence. Unseen synonyms are escalated or
  refused. The casefold exception is an exact phrase.
- Metamorphic checks without an interpreter accept programs whose bug preserves
  the relation. On a second seed they also rejected 2 correct programs.
- The 54-spec result uses hand-written mutants. It is not a sample of agent
  programs, and it was scored before `0151445`.
- In-process seconds are not sandbox cost. The Darwin unit run that includes
  Seatbelt was 33 tests in about 9.2 seconds, then 20 of those tests in about
  6.6 seconds after the boundary fix.
- Hidden intermediate writes are not detected by the artifact checker.
- Benchmark B was not rerun and was not changed.
- Linux bubblewrap conformance remains a refused result (`RTM_NEWADDR`). This
  session did not run bubblewrap, Firecracker, or KVM.
- Four root-only device and ownership fixtures are NOT_RUN for a non-root
  user. See `docs/CI_COVERAGE.md`.
- Native x86/KVM qualification remains NOT_RUN. Authority remains NONE.
- `cargo clippy` and the fuzz-target compile in `tools/dev.py sensitive` were
  not run in this handoff. `cargo fmt --all --check` was run. The Rust
  workspace test command and its result are in the verification log below.

## Unsuccessful approaches, and why they failed

- Repeating the illustrated example until the evaluation count matched the
  larger schedule. False accepts stayed 15/15. Budget without new inputs does
  not close the gap.
- Leaving the three functional tasks on the published acceptance list. That
  list already caught overlap-only interval merges and input-order dependency
  ties. It accepted memorizers, size overfit, an allowance past the stated
  maximum, rejection of `q`, deletion of ZWJ and variation selectors, and NFKC
  of a compatibility character.
- Hand-written held-out literals tied to task identifiers. They caught the
  first gap, and a memorizer of the resulting list still passed. They also do
  not apply to a spec the referee has not named.
- Taking only the first four unseen string symbols. That reopened the ZWJ and
  variation-selector miss. `measure.py` aborted. Restoring the full unseen
  universe closed that particular miss.
- An exact normalized sentence as the only accept path. It had no false accept
  on its labeled rejects and rejected both faithful paraphrases.
- Metamorphic relations as a substitute for an interpreter. At the same budget
  they accepted 204/270 labeled rejects in the committed run, including every
  widened limit and every type confusion.
- Judging a hidden write by the final bytes. The final bytes matched the start
  after a write and restore. The poll and kqueue notes did not.

## Obligation coverage, budgets 4, 8, 16, and 32

`benchmarks/verification_accuracy/cover-results.json` is the first run. Keep
it. Its adaptive family and overall totals are not usable: one adaptive object
kept answers taught by earlier arms. `cover-results-fresh-candidates.json` is
the corrected run, with a new candidate object for every arm and budget.
Neither file replaces `baseline-before.json`, `results.json`, or
`generalized-results.json`. The fast-lane line `FAIL 11 finite controls` was
the matrix test's forced-timeout negative control. That test now captures the
line and still requires exit code 1. An assertion failure still fails the lane.

Thirty-two frozen specs. Each has an independent correct implementation, two
single-feature defects, one discovery pair, two held-out pairs, an adaptive
wrapper around each held-out pair, and a memorizer of the boundary probes.
False rejects were 0. Held-out candidates: 64. Model calls: 0.

| Budget | Realm | Boundary | Stratified | Mutation greedy | Obligation greedy | Property |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 64 | 64 | 25 | 36 | 18 | 53 |
| 8 | 41 | 64 | 20 | 33 | 0 | 48 |
| 16 | 35 | 64 | 12 | 12 | 0 | 47 |
| 32 | 33 | 64 | 0 | 0 | 0 | 45 |

Counts are held-out false accepts. They match in both JSON files. At budget 8
the strongest non-perfect baseline is stratified random, 20/64. Obligation
greedy is 0/64 at the same 2304 executions, and its overall false accepts are
also 0 against 256 defective candidates. Stratified random's corrected overall
false accepts at that budget are 75. False rejects stay 0. At budget 16 the
same pattern holds: greedy 0 overall, stratified and mutation 24 overall, at
4338 executions. At budget 4 the held-out comparison is 18 versus 25, a 28%
relative reduction, short of the 30% research target. Corrected overall false
accepts at budget 4 are mutation 72, greedy 74, exact 58. At budget 32
stratified random, mutation, and greedy all reach 0 false accepts at 6048
executions. Exact search abstains above 80000 combinations.

The selector uses classical greedy maximum coverage of feature pairs. The
width-two recovery questions were reviewed and were not used. None of those
open problems is claimed solved. This result is one frozen comparison, not a
proof about arbitrary agent programs.

## What Codex should do next

Do these in order. Do not tune the verifier on `generalized-results.json` or
on the held-out request sentences.

1. Preserve the JSON records. A change that requires rewriting
   `baseline-before.json` or `results.json` is a new experiment with a new
   filename.
2. Re-score the 54 specs once after `0151445` into a new file. Compare it with
   `generalized-results.json`. Do not edit the generator to chase a difference.
3. Add an adaptive candidate that is shown the first failed input and may
   repair. The current private seed does not cover that threat.
4. Keep a frozen hidden-write set separate from functional accuracy. If runtime
   notes are integrated, report them as a security metric. Do not change
   Benchmark B's historical file.
5. Investigate the hosted Linux `RTM_NEWADDR` bubblewrap failure on a Linux
   host. Do not weaken the test to make macOS success count as Linux success.
6. Extend the request gate only with a new frozen sentence list written before
   looking at its score. The current misses are "RLE", "collapse repeats", and
   "terminal tool". Adding those phrases after the fact is tuning.
7. Leave the Rust artifact checker authoritative for content integrity. Do not
   describe a referee pass as qualified execution.

## Literature and other approaches

These are established approaches. This branch implements small, executable
versions of some of them and does not implement the systems named here.

- Koen Claessen and John Hughes, "QuickCheck: A Lightweight Tool for Random
  Testing of Haskell Programs", ICFP 2000. Random inputs from a specification.
  The equal-budget random arm is the comparison point. On this set it missed
  every widened limit.
- Tsong Yueh Chen, Shing Chi Cheung, and Siu Ming Yiu, metamorphic testing,
  University of Hong Kong technical report HKUST-CS98-01, 1998. Relations
  between outputs. The metamorphic arm uses relations and no interpreter. It
  had the highest false-accept count of the budget-16 arms.
- William M. McKeeman, "Differential Testing for Software", Digital Technical
  Journal 10(1), 1998. The differential arms compare a candidate with an
  independent interpreter.
- Richard A. DeMillo, Richard J. Lipton, and Frederick G. Sayward, "Hints on
  Test Data Selection: Help for the Practicing Programmer", IEEE Computer,
  1978. The mutation arm applies boundary-crossing edits. It did not match
  boundary coverage at the same budget.
- Glenford J. Myers, *The Art of Software Testing*, boundary-value analysis.
  The boundary arm and the REALM mix, which places boundaries first, rejected
  every labeled mutant in the committed 54-spec run.
- Carlos E. Jimenez and others, "SWE-bench: Can Language Models Resolve
  Real-World GitHub Issues?", ICLR 2024. A benchmark of agent issue resolution.
  It is not a substitute for an executable obligation. This branch did not run
  a model.
- Spec-first verifiers such as Dafny, Lean, and Coq check a proof against a
  formal specification. This referee checks executions against an oracle. A
  pass is not a proof.
- Isolation systems such as bubblewrap, gVisor, seccomp, and Firecracker
  constrain effects. Firecracker is described in Alexandru Agache and others,
  "Firecracker: Lightweight Virtualization for Serverless Applications", NSDI
  2020. This branch does not launch Firecracker or KVM. The local kqueue/poll
  experiment is not one of those systems.
- The public REALM documents `docs/COUNTEREXAMPLE.md`, `docs/V7_PREVIEW.md`,
  and `docs/CI_COVERAGE.md` remain the authority for what the artifact checker
  and the hosted lanes do not claim.

## Verification log for this handoff

Observed on Darwin, 9 December 2026.

| Command | Result |
| --- | --- |
| `measure.py` at `179259c` | Byte-identical to `baseline-before.json`. Published false accepts 13/15. Union, not yet used by production, 3/15. |
| `measure.py` at `8921fd7` | Byte-identical to `results.json`. Production false accepts 3/15. False rejects 0/6. |
| `PYTHONPATH=scripts/v7 python3 -B -m unittest` of the six V7 modules listed above | 33 tests, OK, about 9.2 seconds. Includes the Darwin Seatbelt cases. |
| `python3 -B tools/dev.py fast` | PASS. The protocol fixture prints `FAIL 11 finite controls` and the fast lane still exits 0. That line is the retained negative control, not a skipped failure. Native verification NOT_RUN. |
| V7 unit modules again after `0151445` | 20 tests, OK, about 6.6 seconds. |
| `measure.py` on the tip, after `0151445` | Exit 0. Union false accepts 3/15, all `memorizer-union-this-seed`. Output is not byte-identical to `results.json`. |
| `measure.py` on the tip before `0151445` | Exit 1. `drop-zwj-and-variation-selectors` matched the oracle at both seeds. |
| `generalized_eval.py` second draw | Sensitivity check only. See the table above. Not committed. |
| `cargo fmt --all --check` | Exit 0. |
| `cargo test --locked --workspace --offline` inside the agent sandbox | Exit 101. `realm-rewrite` `git_adapter_transplants_disjoint_future_and_refuses_same_region` failed because `git init` could not create `.git/hooks` (`Operation not permitted`). Later packages were not run. This is a sandbox restriction, not a Rust assertion change. |
| `cargo test --locked --workspace --offline` outside that sandbox | Exit 0. 419 passed, 0 failed, 6 ignored. The ignored tests are the documented NOT_RUN qualified-artifact, preserved-publication, and subprocess-helper cases. The git adapter test passed. |
| `cargo clippy`, fuzz compile, `tools/dev.py sensitive`, `tools/dev.py v7` full controller campaign | Not run. |
| Linux bubblewrap, Firecracker, KVM, root-only device fixtures | Not run. Hosted Linux sandbox conformance remains refused. |

## Publication

Destination checked with `gh repo view`: `Lordphoenix1223/REALM`, default branch
`main`, URL `https://github.com/Lordphoenix1223/REALM`. The local `origin`
remote is `https://github.com/Lordphoenix1223/REALM.git`. `origin/main` was
`650b4205fb75b7e366072d81d89ccbd9fe30c5e4` at publication. It was not updated.

Verified on GitHub after the handoff commit `5b15b7f16f25ba38412dc4b80359b56e75489f64`:

- Branch: https://github.com/Lordphoenix1223/REALM/tree/codex/verification-accuracy-20261209
- Draft pull request: https://github.com/Lordphoenix1223/REALM/pull/12
- The pull request was open, draft, based on `main`, and its head SHA matched
  the local branch and the remote branch API.

A later commit records this URL. The complete local bundle is made from the
branch after that commit. Its SHA-256 is stored beside the bundle, not inside
it:

`/Users/artinkennedy/REALM-verification-accuracy-final-20261209.bundle`

`/Users/artinkennedy/REALM-verification-accuracy-final-20261209.bundle.sha256`
