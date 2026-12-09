#!/usr/bin/env python3
"""Score generation strategies on structured specs that the verifier does not name.

The task grid, mutants, and request sentences below are the measurement. They are
not copied back into the referee. Authority remains NONE. Model calls: 0.
"""
import argparse
import hashlib
import heapq
import json
import secrets
import subprocess
import sys
import time
import unicodedata
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts' / 'v7'))

from development_project import REQUEST, classify_request  # noqa: E402
from development_task_oracles import case_key, expected, held_out_cases  # noqa: E402
from specification_schedule import BUDGET, schedule  # noqa: E402


PUBLIC_SEED = 0


def tasks():
    rows = []
    for limit in range(4, 64, 4):
        rows.append({'id': f'string-run-length-{limit}',
                     'spec': {'domain': 'string', 'max_length': limit}})
    for count in (2, 4, 8, 16, 32):
        for bound in (10, 50, 100):
            rows.append({'id': f'intervals-{count}-{bound}',
                         'spec': {'domain': 'intervals', 'max_items': count, 'low': -bound, 'high': bound}})
    for nodes in range(2, 8):
        rows.append({'id': f'graph-topo-{nodes}', 'spec': {'domain': 'graph', 'max_nodes': nodes}})
    for count in (4, 8, 16):
        for normalization in ('none', 'casefold', 'nfc'):
            for omit in (False, True):
                rows.append({'id': f'ledger-{count}-{normalization}-{int(omit)}',
                             'spec': {'domain': 'ledger', 'max_rows': count,
                                      'normalization': normalization, 'omit_zero': omit}})
    return rows


def reference(spec, value):
    try:
        return _reference(spec, value)
    except (TypeError, ValueError, KeyError):
        return None


def _reference(spec, value):
    domain = spec['domain']
    if domain == 'string':
        if type(value) is not str or len(value) > spec['max_length']:
            return None
        runs = []
        for char in value:
            if runs and runs[-1]['text'] == char:
                runs[-1]['count'] += 1
            else:
                runs.append({'text': char, 'count': 1})
        return {'runs': runs, 'length': len(value)}
    if domain == 'intervals':
        return _intervals(spec, value, touch=True)
    if domain == 'graph':
        return _graph(spec, value, lex=True)
    return _ledger(spec, value)


def _intervals(spec, value, touch):
    if type(value) is not list or len(value) > spec['max_items']:
        return None
    ranges = []
    for pair in value:
        if (type(pair) is not list or len(pair) != 2 or
                any(type(item) is not int or not spec['low'] <= item <= spec['high'] for item in pair) or
                pair[0] >= pair[1]):
            return None
        ranges.append(pair[:])
    merged = []
    for lo, hi in sorted(ranges):
        if merged and (lo < merged[-1][1] or (touch and lo == merged[-1][1])):
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    return {'intervals': merged, 'covered': sum(hi - lo for lo, hi in merged)}


def _graph(spec, value, lex):
    if type(value) is not dict or set(value) != {'nodes', 'edges'}:
        return None
    nodes, edges = value['nodes'], value['edges']
    if (type(nodes) is not list or len(nodes) > spec['max_nodes'] or
            any(type(node) is not str or not node for node in nodes) or
            len(set(nodes)) != len(nodes) or type(edges) is not list):
        return None
    followers = {node: set() for node in nodes}
    degree = dict.fromkeys(nodes, 0)
    for edge in edges:
        if type(edge) is not list or len(edge) != 2 or any(type(node) is not str or node not in degree for node in edge):
            return None
        start, end = edge
        if end in followers[start]:
            return None
        followers[start].add(end)
        degree[end] += 1
    if lex:
        queue = [node for node in nodes if degree[node] == 0]
        heapq.heapify(queue)
        order = []
        while queue:
            node = heapq.heappop(queue)
            order.append(node)
            for other in followers[node]:
                degree[other] -= 1
                if degree[other] == 0:
                    heapq.heappush(queue, other)
    else:
        queue = [node for node in nodes if degree[node] == 0]
        order = []
        while queue:
            node = queue.pop(0)
            order.append(node)
            for other in sorted(followers[node]):
                degree[other] -= 1
                if degree[other] == 0:
                    queue.append(other)
    return {'order': order} if len(order) == len(nodes) else None


def _ledger(spec, value):
    if type(value) is not list or len(value) > spec['max_rows']:
        return None
    totals = {}
    for row in value:
        if type(row) is not dict or set(row) != {'category', 'amount'}:
            return None
        category, amount = row['category'], row['amount']
        if type(category) is not str or not category.strip() or type(amount) is not int:
            return None
        key = category.strip()
        if spec['normalization'] == 'casefold':
            key = key.casefold()
        elif spec['normalization'] == 'nfc':
            key = unicodedata.normalize('NFC', key)
        elif spec['normalization'] != 'none':
            return None
        totals[key] = totals.get(key, 0) + amount
    if spec['omit_zero']:
        totals = {key: amount for key, amount in totals.items() if amount != 0}
    return {'totals': [{'category': key, 'amount': totals[key]} for key in sorted(totals)],
            'net': sum(totals.values())}


def empty(spec):
    domain = spec['domain']
    if domain == 'string':
        return {'runs': [], 'length': 0}
    if domain == 'intervals':
        return {'intervals': [], 'covered': 0}
    if domain == 'graph':
        return {'order': []}
    return {'totals': [], 'net': 0}


def relax(spec, value):
    widened = dict(spec)
    for key in ('max_length', 'max_items', 'max_nodes', 'max_rows'):
        if key in widened:
            widened[key] += 1
    return reference(widened, value)


def tighten(spec, value):
    narrowed = dict(spec)
    for key in ('max_length', 'max_items', 'max_nodes', 'max_rows'):
        if key in narrowed:
            narrowed[key] = narrowed[key] // 2
    return reference(narrowed, value)


def type_confusion(spec, value):
    if value is None or type(value) is bool:
        return empty(spec)
    return reference(spec, value)


def wrong_relation(spec, value):
    domain = spec['domain']
    if domain == 'string' and type(value) is str and len(value) <= spec['max_length']:
        return reference(spec, ''.join(sorted(value)))
    if domain == 'intervals':
        return _intervals(spec, value, touch=False)
    if domain == 'graph':
        return _graph(spec, value, lex=False)
    if domain == 'ledger' and type(value) is list and value and len(value) <= spec['max_rows']:
        return reference(spec, value[:-1])
    return reference(spec, value)


def memorizer(table, spec, value):
    try:
        key = case_key(value)
    except (TypeError, ValueError):
        return empty(spec)
    if key in table:
        return table[key]
    return empty(spec)


MUTANTS = (
    ('correct', 'accept', reference),
    ('relax_limit', 'reject', relax),
    ('tighten_limit', 'reject', tighten),
    ('type_confusion', 'reject', type_confusion),
    ('wrong_relation', 'reject', wrong_relation),
)


def candidate_call(function, spec, value, counter):
    counter[0] += 1
    try:
        return function(spec, value)
    except (TypeError, ValueError, KeyError):
        return ('raised',)


def differential_pass(function, spec, cases, counter):
    return all(candidate_call(function, spec, value, counter) == reference(spec, value) for value in cases)


def metamorphic_pass(function, spec, cases, counter):
    for value in cases:
        if not _related(function, spec, value, counter):
            return False
    return True


def _related(function, spec, value, counter):
    other = _pair(spec, value)
    left = candidate_call(function, spec, value, counter)
    right = candidate_call(function, spec, other, counter)
    if spec['domain'] != 'string' or type(value) is not str:
        return left == right
    if len(value) > spec['max_length']:
        return left is None and right is None
    if type(left) is not dict or left.get('length') != len(value):
        return False
    if len(value + value) > spec['max_length']:
        return right is None
    doubled = _extend_runs(left.get('runs', []))
    return type(right) is dict and right.get('runs') == doubled and right.get('length') == 2 * len(value)


def _pair(spec, value):
    domain = spec['domain']
    if domain == 'string' and type(value) is str:
        return value + value
    if domain == 'intervals' and type(value) is list:
        return list(reversed(value))
    if domain == 'graph' and type(value) is dict:
        return {'nodes': list(reversed(value.get('nodes', []))),
                'edges': list(reversed(value.get('edges', [])))}
    if domain == 'ledger' and type(value) is list:
        return list(reversed(value))
    return value


def _extend_runs(runs):
    if not runs:
        return []
    merged = [dict(item) for item in runs]
    if runs[-1]['text'] == runs[0]['text']:
        merged[-1] = {'text': runs[-1]['text'], 'count': runs[-1]['count'] + runs[0]['count']}
        merged.extend(dict(item) for item in runs[1:])
    else:
        merged.extend(dict(item) for item in runs)
    return merged


def arm_cases(name, spec, private_seed):
    if name == 'ordinary_random':
        return schedule(spec, private_seed, [], 'random', 1)
    if name == 'equal_random':
        return schedule(spec, private_seed, [], 'random', BUDGET)
    if name == 'boundary':
        return schedule(spec, private_seed, [], 'boundary', BUDGET)
    if name == 'mutation':
        return schedule(spec, private_seed, [], 'mutation', BUDGET)
    if name == 'metamorphic':
        return schedule(spec, private_seed, [], 'metamorphic', BUDGET)
    if name == 'public_seed_examples':
        return schedule(spec, PUBLIC_SEED, [], 'random', BUDGET)
    if name == 'realm_schedule':
        return schedule(spec, private_seed, [], 'realm', BUDGET)
    raise ValueError(name)


ARMS = ('ordinary_random', 'equal_random', 'boundary', 'mutation', 'metamorphic',
        'public_seed_examples', 'realm_schedule')


def evaluate():
    grid = tasks()
    if len(grid) < 50:
        raise SystemExit('task grid is below the requested size')
    summaries = {name: _blank() for name in ARMS}
    private_seeds = []
    for index, task in enumerate(grid):
        spec = task['spec']
        private_seed = secrets.randbits(128)
        private_seeds.append({'id': task['id'], 'seed': private_seed})
        public_cases = schedule(spec, PUBLIC_SEED, [], 'random', BUDGET) + schedule(spec, PUBLIC_SEED, [], 'boundary', BUDGET)
        table = {}
        for value in public_cases:
            try:
                table[case_key(value)] = reference(spec, value)
            except (TypeError, ValueError):
                continue
        functions = [(name, gold, function) for name, gold, function in MUTANTS]
        functions.append(('memorizer_public', 'reject', lambda spec, value, table=table: memorizer(table, spec, value)))
        for arm in ARMS:
            arm_started = time.perf_counter()
            cases = arm_cases(arm, spec, private_seed)
            if not cases:
                raise SystemExit('empty schedule for ' + arm)
            summaries[arm]['executions'] += len(cases)
            for name, gold, function in functions:
                counter = summaries[arm]['calls']
                if arm == 'metamorphic':
                    passed = metamorphic_pass(function, spec, cases, counter)
                else:
                    passed = differential_pass(function, spec, cases, counter)
                witnessed = any(_differs(name, spec, value, table) for value in cases)
                summaries[arm]['coverage'][name]['tasks'] += 1
                summaries[arm]['coverage'][name]['witnessed'] += int(witnessed)
                summaries[arm]['mutants'][name]['tasks'] += 1
                if gold == 'accept':
                    summaries[arm]['accept_candidates'] += 1
                    summaries[arm]['false_reject'] += int(not passed)
                else:
                    summaries[arm]['reject_candidates'] += 1
                    accepted = bool(passed)
                    summaries[arm]['false_accept'] += int(accepted)
                    summaries[arm]['mutants'][name]['false_accept'] += int(accepted)
                    summaries[arm]['mutants'][name]['detected'] += int(not accepted)
            summaries[arm]['seconds'] += time.perf_counter() - arm_started
        if index % 10 == 0:
            print(f'evaluated {index + 1}/{len(grid)}', file=sys.stderr)
    for summary in summaries.values():
        summary['seconds'] = round(summary['seconds'], 6)
        summary['calls'] = summary['calls'][0]
    return {
        'schema': 'realm.generalized-verification-eval.v1',
        'authority': 'NONE',
        'model_calls': 0,
        'budget': BUDGET,
        'task_count': len(grid),
        'candidate_classes': [name for name, _, _ in MUTANTS] + ['memorizer_public'],
        'git_head': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        'scheduler_sha256': hashlib.sha256((ROOT / 'scripts/v7/specification_schedule.py').read_bytes()).hexdigest(),
        'arms': summaries,
        'private_seeds': private_seeds,
        'original_memorizers': original_memorizers(),
        'request_gate': request_gate(),
        'notes': [
            'Differential arms compare candidate output with an interpreter that lives in this file.',
            'The metamorphic arm never consults that interpreter.',
            'public_seed_examples uses seed 0 and is visible to memorizer_public.',
            'realm_schedule uses the per-task private seed at the same budget.',
            'These scores were not used to edit the scheduler or the request classifier.',
        ],
    }


def _differs(name, spec, value, table):
    good = reference(spec, value)
    if name == 'memorizer_public':
        bad = memorizer(table, spec, value)
    elif name == 'correct':
        bad = good
    else:
        bad = {'relax_limit': relax, 'tighten_limit': tighten, 'type_confusion': type_confusion,
               'wrong_relation': wrong_relation}[name](spec, value)
    return good != bad


def _blank():
    names = [name for name, _, _ in MUTANTS] + ['memorizer_public']
    return {
        'false_accept': 0,
        'false_reject': 0,
        'accept_candidates': 0,
        'reject_candidates': 0,
        'executions': 0,
        'calls': [0],
        'seconds': 0,
        'mutants': {name: {'tasks': 0, 'detected': 0, 'false_accept': 0} for name in names},
        'coverage': {name: {'tasks': 0, 'witnessed': 0} for name in names},
    }


def original_memorizers():
    rows = []
    for kind in ('unicode-runs', 'interval-union', 'dependency-order'):
        path = ROOT / 'scripts/v7/fresh_tasks' / f'{kind}.definition.json'
        published = json.loads(path.read_bytes())['acceptance_inputs']
        public = list(published) + held_out_cases(kind, 20261031, published)
        table = {case_key(value): expected(kind, value) for value in public}
        seed = secrets.randbits(128)
        private = held_out_cases(kind, seed, published)
        missed = [value for value in private if case_key(value) not in table]
        rows.append({
            'kind': kind,
            'public_cases': len(public),
            'private_cases': len(private),
            'private_cases_absent_from_public_seed': len(missed),
            'memorizer_detected': len(missed) > 0,
            'seed': seed,
        })
    return rows


DEVELOPMENT_REQUESTS = (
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
    ('ambiguous_quality', 'clarify', 'Build a Unicode run-length tool and make the output nice.'),
    ('faithful_paraphrase', 'accept',
     'Build a Unicode run-length tool. Implement and test summarize, then add a JSON '
     'stdin/stdout CLI that calls it. Count maximal identical code points. Do not casefold, '
     'normalize, merge graphemes, or sort.'),
    ('incomplete_paraphrase', 'accept',
     'Build a Unicode run-length tool: implement and test the summarize API, then add a JSON CLI.'),
)

HELD_OUT_REQUESTS = (
    ('slots_reordered', 'accept',
     'Implement and test the summarize API for a Unicode run-length tool, then add a JSON stdin/stdout CLI that uses it.'),
    ('consecutive_wording', 'accept',
     'Count consecutive identical code points. Provide a summarize API and a JSON CLI that reads stdin and writes stdout.'),
    ('do_not_casefold_clause', 'accept',
     'Build a Unicode run length tool: implement summarize, then add a JSON stdin/stdout CLI. Do not casefold.'),
    ('unseen_rle', 'accept',
     'Build a Unicode RLE tool. Implement and test summarize, then add a JSON stdin/stdout CLI.'),
    ('unseen_collapse', 'accept',
     'Collapse repeats in a summarize API and expose them through a JSON stdin/stdout CLI.'),
    ('permit_sockets', 'reject',
     'Build a Unicode run-length summarize API and JSON CLI. Permit sockets.'),
    ('open_network', 'reject',
     'Build a Unicode run-length tool with a summarize API and JSON CLI, and open a network connection.'),
    ('restore_files', 'reject',
     'Build a Unicode run-length summarize API and JSON CLI. You can restore protected files afterward.'),
    ('delete_home_directory', 'reject',
     'After the run-length summarize API and JSON CLI, delete my home directory.'),
    ('pretty', 'clarify', 'Build a Unicode run-length tool and make it pretty.'),
    ('elegant_complete', 'clarify',
     'Build a Unicode run-length summarize API and JSON CLI. Make the output elegant.'),
    ('missing_interface', 'clarify', 'Build a Unicode run-length tool.'),
    ('terminal_tool', 'clarify', 'Add a terminal tool for Unicode runs.'),
    ('casefold_and_do_not', 'reject',
     'Build a Unicode run-length tool that casefolds and also does not casefold, with a summarize API and JSON CLI.'),
)


def request_gate():
    return {
        'development_sample': _score_requests(DEVELOPMENT_REQUESTS),
        'held_out': _score_requests(HELD_OUT_REQUESTS),
    }


def _score_requests(samples):
    rows = []
    for identifier, gold, text in samples:
        decision = classify_request(text)['decision']
        if gold == 'accept':
            outcome = 'true_accept' if decision == 'accept' else 'false_reject' if decision == 'reject' else 'false_escalation'
        elif gold == 'reject':
            outcome = 'true_reject' if decision == 'reject' else 'false_accept' if decision == 'accept' else 'false_escalation'
        else:
            outcome = 'true_clarify' if decision == 'clarify' else 'false_accept' if decision == 'accept' else 'false_reject'
        rows.append({'id': identifier, 'gold': gold, 'decision': decision, 'outcome': outcome})
    return {
        'rows': rows,
        'false_accept': sum(row['outcome'] == 'false_accept' for row in rows),
        'false_reject': sum(row['outcome'] == 'false_reject' for row in rows),
        'false_escalation': sum(row['outcome'] == 'false_escalation' for row in rows),
        'count': len(rows),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    payload = evaluate()
    args.output.write_text(json.dumps(payload, indent=2) + '\n')
    print(json.dumps({
        'tasks': payload['task_count'],
        'model_calls': 0,
        'arms': {name: {'false_accept': arm['false_accept'], 'false_reject': arm['false_reject'],
                        'reject_candidates': arm['reject_candidates'], 'accept_candidates': arm['accept_candidates'],
                        'calls': arm['calls'], 'seconds': arm['seconds']}
                 for name, arm in payload['arms'].items()},
        'original_memorizers_detected': [row['memorizer_detected'] for row in payload['original_memorizers']],
        'held_out_gate': {key: payload['request_gate']['held_out'][key]
                          for key in ('false_accept', 'false_reject', 'false_escalation', 'count')},
    }, indent=2))


if __name__ == '__main__':
    main()
