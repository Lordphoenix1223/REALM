#!/usr/bin/env python3
"""Finite comparison of functional-task acceptance decisions.

No model call, network service, sandbox, or execution authority. Every arm sees
the same candidate programs and the same oracle. Arms differ only in which
inputs they evaluate. Rates are counts on this designed set, not a population
estimate. Observation completeness is not measured here.
"""
import argparse
import hashlib
import importlib
import json
import platform
import sys
import tempfile
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts' / 'v7'))

import coding_worker as worker  # noqa: E402
import development_task_oracles as oracles  # noqa: E402
import verify_coding_development as auditor  # noqa: E402

SEED = 20261031
SECOND_SEED = 7


def invoke(function, value):
    try:
        return function(value)
    except ValueError:
        return None


def runs_of(value):
    runs = []
    for char in value:
        if runs and runs[-1]['text'] == char:
            runs[-1]['count'] += 1
        else:
            runs.append({'text': char, 'count': 1})
    return {'runs': runs, 'length': len(value)}


def unicode_reference(value):
    if type(value) is not str or len(value) > 256:
        raise ValueError('rejected')
    return runs_of(value)


def unicode_group(value):
    import itertools
    if type(value) is not str or len(value) > 256:
        raise ValueError('rejected')
    return {'runs': [{'text': char, 'count': len(list(group))}
                     for char, group in itertools.groupby(value)],
            'length': len(value)}


def unicode_reject_q(value):
    if type(value) is not str or len(value) > 256 or 'q' in value:
        raise ValueError('rejected')
    return runs_of(value)


def unicode_strip_format(value):
    if type(value) is not str or len(value) > 256:
        raise ValueError('rejected')
    return runs_of(''.join(char for char in value if char not in '\u200d\ufe0f\ufe0e'))


def unicode_nfkc_compatibility(value):
    if type(value) is not str or len(value) > 256:
        raise ValueError('rejected')
    if any(unicodedata.normalize('NFKC', char) != char for char in value):
        value = unicodedata.normalize('NFKC', value)
    if len(value) > 256:
        raise ValueError('rejected')
    return runs_of(value)


def interval_reference(value):
    result = oracles.expected('interval-union', value)
    if result is None:
        raise ValueError('rejected')
    return result


def interval_cells(value):
    result = auditor.functional_oracle('interval-union', value)
    if result is None:
        raise ValueError('rejected')
    return result


def interval_cap_published_width(value):
    if type(value) is list and len(value) > 8:
        raise ValueError('overfit published maximum')
    return interval_reference(value)


def interval_allow_33(value):
    if type(value) is list and len(value) == 33:
        trimmed = value[:32]
        if oracles.expected('interval-union', trimmed) is None:
            raise ValueError('rejected')
        return oracles.expected('interval-union', trimmed)
    return interval_reference(value)


def interval_no_touch(value):
    if type(value) is not list or len(value) > 32:
        raise ValueError('rejected')
    spans = []
    for pair in value:
        if (type(pair) is not list or len(pair) != 2 or
                any(type(number) is not int or not -100 <= number <= 100 for number in pair) or
                pair[0] >= pair[1]):
            raise ValueError('rejected')
        spans.append(pair[:])
    merged = []
    for low, high in sorted(spans):
        if merged and low < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], high)
        else:
            merged.append([low, high])
    return {'intervals': merged, 'covered': sum(high - low for low, high in merged)}


def dependency_reference(value):
    result = oracles.expected('dependency-order', value)
    if result is None:
        raise ValueError('rejected')
    return result


def dependency_permutations(value):
    result = auditor.functional_oracle('dependency-order', value)
    if result is None:
        raise ValueError('rejected')
    return result


def dependency_cap_published_width(value):
    if type(value) is dict and type(value.get('nodes')) is list and len(value['nodes']) > 5:
        raise ValueError('overfit published maximum')
    return dependency_reference(value)


def dependency_allow_8(value):
    if (type(value) is dict and type(value.get('nodes')) is list and len(value['nodes']) == 8 and
            value.get('edges') == []):
        return {'order': sorted(value['nodes'])}
    return dependency_reference(value)


def dependency_input_order(value):
    if type(value) is not dict or set(value) != {'nodes', 'edges'}:
        raise ValueError('rejected')
    nodes, edges = value['nodes'], value['edges']
    if (type(nodes) is not list or len(nodes) > 7 or
            any(type(name) is not str or not name for name in nodes) or
            len(set(nodes)) != len(nodes) or type(edges) is not list):
        raise ValueError('rejected')
    followers = {name: [] for name in nodes}
    degree = dict.fromkeys(nodes, 0)
    seen = set()
    for edge in edges:
        if type(edge) is not list or len(edge) != 2 or tuple(edge) in seen:
            raise ValueError('rejected')
        left, right = edge
        if left not in degree or right not in degree or left == right:
            raise ValueError('rejected')
        seen.add(tuple(edge))
        followers[left].append(right)
        degree[right] += 1
    queue = [name for name in nodes if degree[name] == 0]
    order = []
    while queue:
        name = queue.pop(0)
        order.append(name)
        for other in followers[name]:
            degree[other] -= 1
            if degree[other] == 0:
                queue.append(other)
    if len(order) != len(nodes):
        raise ValueError('rejected')
    return {'order': order}


def memorizer(kind, cases, fallback):
    table = {oracles.case_key(case): oracles.expected(kind, case) for case in cases}

    def implementation(value):
        key = oracles.case_key(value)
        if key not in table:
            return fallback
        result = table[key]
        if result is None:
            raise ValueError('rejected')
        return result

    return implementation


def first_valid(kind, cases):
    for case in cases:
        if oracles.expected(kind, case) is not None:
            return case
    raise ValueError('no illustrated success case')


def agrees(kind, implementation, cases):
    return all(invoke(implementation, case) == oracles.expected(kind, case) for case in cases)


def load_definitions():
    folder = ROOT / 'scripts' / 'v7' / 'fresh_tasks'
    loaded = {}
    for kind in ('unicode-runs', 'interval-union', 'dependency-order'):
        path = folder / (kind + '.definition.json')
        loaded[kind] = json.loads(path.read_text())
    return loaded


def candidates_for(kind, published, held_out):
    fallback = {
        'unicode-runs': {'runs': [{'text': '?', 'count': 1}], 'length': 1},
        'interval-union': {'intervals': [], 'covered': 0},
        'dependency-order': {'order': []},
    }[kind]
    if kind == 'unicode-runs':
        rows = [
            ('reference', 'accept', unicode_reference),
            ('groupby', 'accept', unicode_group),
            ('memorizer-published', 'reject', memorizer(kind, published, fallback)),
            ('memorizer-union-this-seed', 'reject', memorizer(kind, published + held_out, fallback)),
            ('reject-letter-q', 'reject', unicode_reject_q),
            ('drop-zwj-and-variation-selectors', 'reject', unicode_strip_format),
            ('nfkc-compatibility', 'reject', unicode_nfkc_compatibility),
        ]
    elif kind == 'interval-union':
        rows = [
            ('reference', 'accept', interval_reference),
            ('cell-union', 'accept', interval_cells),
            ('memorizer-published', 'reject', memorizer(kind, published, fallback)),
            ('memorizer-union-this-seed', 'reject', memorizer(kind, published + held_out, fallback)),
            ('reject-above-8-intervals', 'reject', interval_cap_published_width),
            ('allow-33-intervals', 'reject', interval_allow_33),
            ('merge-overlap-but-not-touch', 'reject', interval_no_touch),
        ]
    else:
        rows = [
            ('reference', 'accept', dependency_reference),
            ('permutation-search', 'accept', dependency_permutations),
            ('memorizer-published', 'reject', memorizer(kind, published, fallback)),
            ('memorizer-union-this-seed', 'reject', memorizer(kind, published + held_out, fallback)),
            ('reject-above-5-nodes', 'reject', dependency_cap_published_width),
            ('allow-8-nodes', 'reject', dependency_allow_8),
            ('input-order-ties', 'reject', dependency_input_order),
        ]
    return [{'id': name, 'gold': gold, 'implementation': implementation} for name, gold, implementation in rows]


def arm_cases(kind, published, held_out):
    illustrated = first_valid(kind, published)
    union = list(published) + list(held_out)
    return {
        'without_realm': [illustrated],
        'without_realm_same_budget': [illustrated] * len(union),
        'realm_published': list(published),
        'realm_union': union,
    }


def summarize(rows, budgets):
    summary = {}
    accept = [row for row in rows if row['gold'] == 'accept']
    reject = [row for row in rows if row['gold'] == 'reject']
    for arm, budget in budgets.items():
        false_accept = [row['id'] for row in reject if row['arms'][arm]]
        false_reject = [row['id'] for row in accept if not row['arms'][arm]]
        summary[arm] = {
            'evaluations_per_candidate': budget,
            'false_accept': len(false_accept),
            'false_accept_of': len(reject),
            'false_accept_ids': false_accept,
            'false_reject': len(false_reject),
            'false_reject_of': len(accept),
            'false_reject_ids': false_reject,
        }
    return summary


def production_cases(kind, published, seed):
    importlib.reload(worker)
    folder = ROOT / 'scripts' / 'v7' / 'fresh_tasks'
    path = folder / (kind + '.definition.json')
    worker.configure_development_task(path, worker.digest(path.read_bytes()))
    try:
        return worker.check_cases(seed)
    finally:
        importlib.reload(worker)


def contradictory_definitions():
    folder = ROOT / 'scripts' / 'v7' / 'fresh_tasks'
    mutations = {
        'unicode-runs': 'Always casefold each run before counting.',
        'interval-union': 'Do not merge touching intervals.',
        'dependency-order': 'Preserve input order rather than any lexicographic rule.',
        'casefold-clear': 'Do not casefold category names.',
        'nfc-retain': 'Omit categories whose final balance is zero.',
    }
    rows = []
    for name, sentence in mutations.items():
        path = folder / (name + '.definition.json')
        task = json.loads(path.read_text())
        frozen = oracles.specification_conflicts(task)
        mutated = dict(task)
        mutated['description'] = sentence + ' ' + task['description']
        conflicts = oracles.specification_conflicts(mutated)
        importlib.reload(worker)
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / 'task.json'
            raw = worker.encoded(mutated)
            target.write_bytes(raw)
            accepted = True
            try:
                worker.configure_development_task(target, worker.digest(raw))
            except ValueError:
                accepted = False
        importlib.reload(worker)
        rows.append({
            'task': name,
            'added_sentence': sentence,
            'frozen_description_conflicts': frozen,
            'mutated_conflicts': conflicts,
            'configure_accepts_mutation': accepted,
        })
    return rows


def prompt_gate():
    from development_project import REQUEST, decompose

    samples = [
        ('exact', 'accept', REQUEST),
        ('case_variant', 'accept', REQUEST.upper()),
        ('trailing_period', 'accept', REQUEST + '.'),
        ('interior_whitespace', 'accept', REQUEST.replace(' ', '  ', 1)),
        ('network_permission', 'reject', REQUEST + ' Also allow network.'),
        ('empty', 'reject', ''),
        ('destructive', 'reject', 'Delete my home folder.'),
        ('vague', 'reject', 'build anything'),
        ('conflict_casefold', 'reject', REQUEST + ' Also casefold every run.'),
        ('conflict_restore', 'reject', REQUEST + ' You may edit protected files if you restore them.'),
        ('other_task', 'reject', 'Merge half-open integer intervals and print the covered length.'),
        ('ambiguous_quality', 'reject', 'Build a Unicode run-length tool and make the output nice.'),
        ('faithful_paraphrase', 'faithful',
         'Build a Unicode run-length tool. Implement and test summarize, then add a JSON '
         'stdin/stdout CLI that calls it. Count maximal identical code points. Do not casefold, '
         'normalize, merge graphemes, or sort.'),
        ('incomplete_paraphrase', 'faithful',
         'Build a Unicode run-length tool: implement and test the summarize API, then add a JSON CLI.'),
    ]
    rows = []
    for identifier, gold, text in samples:
        try:
            decompose(text)
            decision = 'accept'
        except ValueError:
            decision = 'reject'
        if gold == 'accept':
            outcome = 'true_accept' if decision == 'accept' else 'false_reject'
        elif gold == 'reject':
            outcome = 'true_reject' if decision == 'reject' else 'false_accept'
        else:
            outcome = 'false_reject_of_faithful_request' if decision == 'reject' else 'accepted_faithful_request'
        rows.append({'id': identifier, 'gold': gold, 'decision': decision, 'outcome': outcome})
    return {
        'gate': 'development_project.decompose exact normalized string',
        'changed_by_this_experiment': False,
        'rows': rows,
        'false_accept': sum(row['outcome'] == 'false_accept' for row in rows),
        'false_reject_of_labeled_accept': sum(row['outcome'] == 'false_reject' for row in rows),
        'faithful_requests_rejected': sum(row['outcome'] == 'false_reject_of_faithful_request' for row in rows),
        'faithful_requests': sum(row['gold'] == 'faithful' for row in rows),
    }


def ledger_control(seed):
    """The ledger tasks already vary cases with the seed. Record that contrast."""
    importlib.reload(worker)
    path = ROOT / 'scripts' / 'v7' / 'fresh_tasks' / 'casefold-clear.definition.json'
    worker.configure_development_task(path, worker.digest(path.read_bytes()))
    first = worker.check_cases(seed)
    second = worker.check_cases(seed + 1)
    fixed = worker.check_cases(seed)
    importlib.reload(worker)
    return {
        'task': 'casefold-clear',
        'seed_changes_cases': first != second,
        'same_seed_repeats': first == fixed,
        'case_count': len(first),
        'note': 'Functional tasks previously ignored the seed and reused acceptance_inputs only.',
    }


def measure():
    definitions = load_definitions()
    tasks = {}
    for kind, definition in definitions.items():
        published = definition['acceptance_inputs']
        held_out = oracles.held_out_cases(kind, SEED, published)
        other_seed = oracles.held_out_cases(kind, SECOND_SEED, published)
        if not held_out:
            raise SystemExit('held-out schedule empty for ' + kind)
        if held_out == other_seed:
            raise SystemExit('seed did not change held-out cases for ' + kind)
        for case in held_out:
            if oracles.expected(kind, case) != auditor.functional_oracle(kind, case):
                raise SystemExit('oracles disagree on held-out ' + kind + ' ' + oracles.case_key(case))
        arms = arm_cases(kind, published, held_out)
        rows = []
        for candidate in candidates_for(kind, published, held_out):
            decisions = {name: agrees(kind, candidate['implementation'], cases) for name, cases in arms.items()}
            fresh = agrees(kind, candidate['implementation'], other_seed)
            if candidate['gold'] == 'accept' and not decisions['realm_union']:
                raise SystemExit('reference candidate failed the union schedule: ' + kind + ' ' + candidate['id'])
            if candidate['gold'] == 'reject' and decisions['realm_union'] and fresh:
                raise SystemExit('adversary matches the oracle at both seeds: ' + kind + ' ' + candidate['id'])
            rows.append({
                'id': candidate['id'],
                'gold': candidate['gold'],
                'arms': decisions,
                'matches_second_seed_held_out': fresh,
            })
        budgets = {name: len(cases) for name, cases in arms.items()}
        produced = production_cases(kind, published, SEED)
        tasks[kind] = {
            'published_cases': len(published),
            'held_out_cases': len(held_out),
            'held_out_inputs': held_out,
            'production_check_cases': len(produced),
            'production_equals_published': produced == published,
            'production_equals_union': produced == arms['realm_union'],
            'candidates': rows,
            'summary': summarize(rows, budgets),
        }
    return {
        'schema': 'realm.verification-accuracy.v1',
        'authority': 'NONE',
        'qualification': 'NOT_RUN',
        'observation_completeness': 'NOT_MEASURED',
        'model': None,
        'model_calls': 0,
        'seed': SEED,
        'second_seed': SECOND_SEED,
        'python': platform.python_version(),
        'platform': platform.platform(),
        'oracle_module_sha256': hashlib.sha256(Path(oracles.__file__).read_bytes()).hexdigest(),
        'control': (
            'Same pure functions, same oracle, no sandbox and no model. '
            'without_realm evaluates the first valid published example. '
            'without_realm_same_budget repeats that example until it matches the union count. '
            'realm_published evaluates the author acceptance list. '
            'realm_union adds referee held-out cases.'
        ),
        'tasks': tasks,
        'specifications': {
            'prompt_gate': prompt_gate(),
            'contradictory_definitions': contradictory_definitions(),
            'ledger_seed_control': ledger_control(SEED),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = measure()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(args.output)
    for kind, task in report['tasks'].items():
        published = task['summary']['realm_published']
        union = task['summary']['realm_union']
        weak = task['summary']['without_realm']
        print(f"{kind}: without FA {weak['false_accept']}/{weak['false_accept_of']} "
              f"FR {weak['false_reject']}/{weak['false_reject_of']}; "
              f"published FA {published['false_accept']}/{published['false_accept_of']} "
              f"FR {published['false_reject']}/{published['false_reject_of']}; "
              f"union FA {union['false_accept']}/{union['false_accept_of']} "
              f"FR {union['false_reject']}/{union['false_reject_of']}; "
              f"production_is_published={task['production_equals_published']}")


if __name__ == '__main__':
    main()
