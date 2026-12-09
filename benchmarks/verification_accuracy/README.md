# Functional verification accuracy

Finite comparison of one illustrated example, the published acceptance list,
and the referee schedule that also contains held-out obligation cases. No model
calls. Counts belong to this designed set only. Authority remains NONE.
Observation completeness is not measured.

```sh
python3 -B benchmarks/verification_accuracy/measure.py --output /tmp/realm-verification-accuracy.json
PYTHONPATH=scripts/v7 python3 -B -m unittest scripts.v7.test_fresh_development_task scripts.v7.test_development_project -v
```

The macOS process check uses Seatbelt. A nested sandbox that blocks
`sandbox-exec` fails that test; rerun it outside that sandbox.

`baseline-before.json` records the referee before it consulted held-out cases:
`production_equals_published` is true, and all five contradictory descriptions
were accepted. `results.json` records the same candidates after the change:
`production_equals_union` is true, and those five descriptions are refused.
Both files are historical records of that first comparison. Do not regenerate
them. Later commits derive held-out inputs from domain limits, so this script
no longer reproduces those two JSON files.

| Arm | What it evaluates |
| --- | --- |
| `without_realm` | First valid published example |
| `without_realm_same_budget` | That example repeated until the count matches the union |
| `realm_published` | Author acceptance list |
| `realm_union` | Acceptance list plus referee held-out cases |

On 15 labeled rejects and 6 labeled accepts, false rejects stayed 0. False
accepts were 15, 15, 13, and 3 for those four arms. The three remaining accepts
are memorizers of the union at seed 20261031; each fails seed 7. The exact
request gate was not loosened in that comparison: it still rejected both
faithful paraphrases in the prompt sample.

## Generalized schedule

`generalized_eval.py` scores 54 structured specs that the referee does not
name: string, interval, graph, and ledger limits. The interpreter and the
mutants live in that script. It makes no model calls. Differential arms compare
outputs with that interpreter. The metamorphic arm does not.

Each budget-16 arm scheduled 864 inputs. `all()` stops at the first mismatch,
so candidate-call counts are lower than inputs times candidates. False rejects
on the 54 correct implementations were 0 on every arm.

| Arm | False accepts | False rejects | Candidate calls | Seconds |
| --- | ---: | ---: | ---: | ---: |
| One random input | 192/270 | 0/54 | 324 | 0.005 |
| 16 random inputs | 99/270 | 0/54 | 2959 | 0.038 |
| 16 boundary inputs | 0/270 | 0/54 | 2594 | 0.044 |
| 16 mutation inputs | 102/270 | 0/54 | 3203 | 0.038 |
| 16 metamorphic checks | 204/270 | 0/54 | 8498 | 0.059 |
| 16 public-seed examples | 153/270 | 0/54 | 3801 | 0.048 |
| REALM mix, private seed, 16 inputs | 0/270 | 0/54 | 2581 | 0.031 |

The 270 rejects are five classes across 54 tasks: a widened limit, a tightened
limit, bool/None accepted as empty, a wrong but relation-preserving transform,
and a memorizer of the public seed. Random inputs witnessed a too-wide limit on
0/54 tasks. Boundary inputs and the REALM mix witnessed every class on 54/54.
The metamorphic arm witnessed inputs that still agreed with its relations, so
witness counts there are higher than detection counts. These seconds are
in-process interpreter time, not Seatbelt time.

A fresh private seed makes the three original union memorizers miss 17 to 23
scheduled inputs. The seed is stored for replay. Publishing that record makes
the seed available to a later candidate.

The request classifier accepts the 14-sentence development sample under the
labels fixed before the held-out sentences were scored. On 14 held-out
sentences it accepted 3 of 5 faithful paraphrases, escalated the two that used
unseen synonyms, rejected 5 of 5 contradictions, and clarified 3 of 4 ambiguous
requests. It refused "Add a terminal tool for Unicode runs." instead of asking.
No held-out sentence was accepted when the label was reject or clarify. The
classifier was not edited after these counts.

`runtime_effects.py` is a separate observation. A file was overwritten and
restored; the final bytes matched the start, and both a poll and a macOS
kqueue write note saw the foreign bytes. Creating and unlinking a file produced
a directory note while the final directory listing was empty. That is not
functional-task accuracy and it does not change the artifact checker.
