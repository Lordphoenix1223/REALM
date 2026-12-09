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
Both files were produced by this script. Re-running it reproduces the after
state only.

| Arm | What it evaluates |
| --- | --- |
| `without_realm` | First valid published example |
| `without_realm_same_budget` | That example repeated until the count matches the union |
| `realm_published` | Author acceptance list |
| `realm_union` | Acceptance list plus referee held-out cases |

On 15 labeled rejects and 6 labeled accepts, false rejects stayed 0. False
accepts were 15, 15, 13, and 3 for those four arms. The three remaining accepts
are memorizers of the union at seed 20261031; each fails seed 7. The exact
request gate was not loosened: it still rejects both faithful paraphrases in
the prompt sample.
