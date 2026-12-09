#!/usr/bin/env python3
"""Compare test selectors on frozen discovery and held-out defect families.

Discovery defects are visible only to the mutation-coverage selector. The
obligation selector sees features, not defect names. Held-out families are
scored after selection. Model calls: 0. Authority: NONE.
"""
import argparse
import heapq
import itertools
import json
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts' / 'v7'))

import obligation_cover as cover  # noqa: E402
from specification_schedule import schedule  # noqa: E402


BUDGETS = (4, 8, 16, 32)
POOL_SEED = 0
TIE_SEED = 0

# Written before the run. The mutation selector receives only DISCOVERY.
DISCOVERY = {
    'string': (('single', 'over_limit'), ('single', 'none_type'), ('pair', 'at_limit', 'compat')),
    'intervals': (('single', 'over_limit'), ('single', 'none_type'), ('pair', 'at_limit', 'overlap')),
    'graph': (('single', 'over_limit'), ('single', 'none_type'), ('pair', 'at_limit', 'edge')),
    'ledger': (('single', 'over_limit'), ('single', 'none_type'), ('pair', 'at_limit', 'zero_amount')),
}
HELD_OUT = {
    'string': (('pair', 'at_limit', 'format_char'), ('pair', 'over_limit', 'compat')),
    'intervals': (('pair', 'at_limit', 'touch'), ('pair', 'over_limit', 'touch')),
    'graph': (('pair', 'at_limit', 'tie'), ('pair', 'tie', 'edge')),
    'ledger': (('pair', 'at_limit', 'mixed_case'), ('pair', 'multi', 'zero_amount')),
}


def tasks():
    rows = []
    for limit in (8, 12, 16, 24, 32, 48):
        rows.append({'id': f'string-{limit}', 'spec': {'domain': 'string', 'max_length': limit}})
    for count in (4, 8, 16):
        for bound in (20, 50, 100):
            rows.append({'id': f'intervals-{count}-{bound}',
                         'spec': {'domain': 'intervals', 'max_items': count, 'low': -bound, 'high': bound}})
    for nodes in range(3, 8):
        rows.append({'id': f'graph-{nodes}', 'spec': {'domain': 'graph', 'max_nodes': nodes}})
    for count in (4, 8, 16):
        for normalization in ('none', 'casefold'):
            for omit in (False, True):
                rows.append({'id': f'ledger-{count}-{normalization}-{int(omit)}',
                             'spec': {'domain': 'ledger', 'max_rows': count,
                                      'normalization': normalization, 'omit_zero': omit}})
    return rows


def reference(spec, value):
    try:
        return _reference(spec, value)
    except (TypeError, ValueError):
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
        if type(value) is not list or len(value) > spec['max_items']:
            return None
        spans = []
        for pair in value:
            if (type(pair) is not list or len(pair) != 2 or
                    any(type(item) is not int or not spec['low'] <= item <= spec['high'] for item in pair) or
                    pair[0] >= pair[1]):
                return None
            spans.append(pair[:])
        merged = []
        for lo, hi in sorted(spans):
            if merged and lo <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        return {'intervals': merged, 'covered': sum(hi - lo for lo, hi in merged)}
    if domain == 'graph':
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
        return {'order': order} if len(order) == len(nodes) else None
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
        elif spec['normalization'] != 'none':
            return None
        totals[key] = totals.get(key, 0) + amount
    if spec['omit_zero']:
        totals = {key: amount for key, amount in totals.items() if amount != 0}
    return {'totals': [{'category': key, 'amount': totals[key]} for key in sorted(totals)],
            'net': sum(totals.values())}


def independent(spec, value):
    """A second implementation. Grouped runs, right-to-left merge, input-order rejected."""
    domain = spec['domain']
    if domain == 'string':
        if type(value) is not str or len(value) > spec['max_length']:
            return None
        runs = [{'text': key, 'count': sum(1 for _ in group)}
                for key, group in itertools.groupby(value)]
        return {'runs': runs, 'length': len(value)}
    if domain == 'intervals':
        good = reference(spec, value)
        if good is None:
            return None
        spans = sorted(pair[:] for pair in value)
        merged = []
        for lo, hi in reversed(spans):
            if merged and lo <= merged[0][1] and hi >= merged[0][0]:
                merged[0][0] = min(merged[0][0], lo)
                merged[0][1] = max(merged[0][1], hi)
            else:
                merged.insert(0, [lo, hi])
        return {'intervals': merged, 'covered': sum(hi - lo for lo, hi in merged)}
    if domain == 'graph':
        return _graph_min_scan(spec, value)
    return _ledger_reverse(spec, value)


def predicate(kind):
    if kind[0] == 'single':
        name = kind[1]
        return lambda feats, name=name: name in feats
    left, right = kind[1], kind[2]
    return lambda feats, left=left, right=right: left in feats and right in feats


def corrupt(spec, good):
    if good is None:
        if spec['domain'] == 'string':
            return {'runs': [], 'length': 0}
        if spec['domain'] == 'intervals':
            return {'intervals': [], 'covered': 0}
        if spec['domain'] == 'graph':
            return {'order': []}
        return {'totals': [], 'net': 0}
    if spec['domain'] == 'string':
        return {'runs': [], 'length': good['length'] + 1}
    if spec['domain'] == 'intervals':
        return {'intervals': [], 'covered': good['covered'] + 1}
    if spec['domain'] == 'graph':
        return {'order': list(reversed(good['order'])) + ['?']}
    return {'totals': [], 'net': good['net'] + 1}


def mutant(spec, kind):
    accepts = predicate(kind)

    def function(value):
        good = reference(spec, value)
        if accepts(cover.feature_set(spec, value)):
            return corrupt(spec, good)
        return good
    return function


class Adaptive:
    def __init__(self, function):
        self.function = function
        self.known = {}

    def __call__(self, value):
        key = cover._key(value)
        if key in self.known:
            return self.known[key]
        return self.function(value)

    def learn(self, value, expected):
        self.known[cover._key(value)] = expected


def _graph_min_scan(spec, value):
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
    ready = [node for node in nodes if degree[node] == 0]
    order = []
    while ready:
        node = min(ready)
        ready.remove(node)
        order.append(node)
        for other in followers[node]:
            degree[other] -= 1
            if degree[other] == 0:
                ready.append(other)
    return {'order': order} if len(order) == len(nodes) else None


def _ledger_reverse(spec, value):
    if type(value) is not list or len(value) > spec['max_rows']:
        return None
    totals = {}
    for row in reversed(value):
        if type(row) is not dict or set(row) != {'category', 'amount'}:
            return None
        category, amount = row['category'], row['amount']
        if type(category) is not str or not category.strip() or type(amount) is not int:
            return None
        key = category.strip()
        if spec['normalization'] == 'casefold':
            key = key.casefold()
        elif spec['normalization'] != 'none':
            return None
        totals[key] = amount + totals.get(key, 0)
    if spec['omit_zero']:
        totals = {key: amount for key, amount in totals.items() if amount != 0}
    return {'totals': [{'category': key, 'amount': totals[key]} for key in sorted(totals)],
            'net': sum(totals.values())}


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


def evaluate():
    grid = tasks()
    for domain in DISCOVERY:
        if set(DISCOVERY[domain]) & set(HELD_OUT[domain]):
            raise SystemExit('discovery and held-out defects overlap')
    summaries = {}
    for budget in BUDGETS:
        summaries[str(budget)] = {}
    for task in grid:
        spec = task['spec']
        domain = spec['domain']
        pool = cover.generate_pool(spec, POOL_SEED)
        for item in pool:
            if independent(spec, item['value']) != reference(spec, item['value']):
                raise SystemExit('independent implementation disagrees: ' + task['id'])
        discovery = [mutant(spec, kind) for kind in DISCOVERY[domain]]
        kill = {}
        for index, item in enumerate(pool):
            kill[index] = {name for name, function in zip(_names(DISCOVERY[domain]), discovery)
                           if function(item['value']) != reference(spec, item['value'])}
        selectors = _selectors(spec, pool, kill)
        for budget in BUDGETS:
            for arm, selector in selectors.items():
                # Fresh candidates per arm. An adaptive wrapper must not keep
                # answers taught by an earlier selector or a smaller budget.
                candidates = _candidates(spec, pool, domain)
                bucket = summaries[str(budget)].setdefault(arm, _blank())
                started = time.perf_counter()
                selected = selector(budget)
                bucket['generation_seconds'] += time.perf_counter() - started
                if selected is None:
                    for _name, family, _function, _learn in candidates:
                        bucket['abstain'] += 1
                        bucket['families'][family]['abstain'] += 1
                    continue
                for _name, family, function, learn in candidates:
                    passed, calls = _check(spec, function, selected, learn)
                    bucket['executions'] += calls
                    if family == 'correct':
                        bucket['false_reject'] += int(not passed)
                        bucket['accept_candidates'] += 1
                    else:
                        bucket['false_accept'] += int(passed)
                        bucket['reject_candidates'] += 1
                        bucket['families'][family]['false_accept'] += int(passed)
                        bucket['families'][family]['candidates'] += 1
    for budget in summaries.values():
        for summary in budget.values():
            summary['generation_seconds'] = round(summary['generation_seconds'], 6)
    return {
        'schema': 'realm.obligation-cover-eval.v1',
        'authority': 'NONE',
        'model_calls': 0,
        'task_count': len(grid),
        'budgets': list(BUDGETS),
        'pool_seed': POOL_SEED,
        'tie_seed': TIE_SEED,
        'discovery': DISCOVERY,
        'held_out': HELD_OUT,
        'notes': [
            'Obligation selection uses features only.',
            'Mutation selection uses discovery defects only.',
            'Held-out defects are scored after selection and were not used to choose tests.',
            'Width-two recovery was reviewed and not used. Its open problems are not solved here.',
            'Exact search abstains when the combination count exceeds 80000.',
            'Each arm receives new candidate objects. Adaptive memory does not cross arms or budgets.',
        ],
        'arms': summaries,
    }


def _selectors(spec, pool, kill):
    def mutation(budget):
        return cover.select_mutation(pool, budget, lambda index: kill[index], TIE_SEED)

    def realm(budget):
        return schedule(spec, POOL_SEED, [], 'realm', budget)

    return {
        'realm_schedule': realm,
        'boundary': lambda budget: cover.select_boundary(pool, budget),
        'stratified_random': lambda budget: cover.select_stratified(pool, budget, POOL_SEED),
        'mutation_greedy': mutation,
        'obligation_greedy': lambda budget: cover.select_greedy(pool, budget, TIE_SEED),
        'obligation_exact': lambda budget: cover.select_exact(pool, budget),
    }


def _candidates(spec, pool, domain):
    rows = [('correct', 'correct', lambda value, spec=spec: independent(spec, value), False)]
    for kind in DISCOVERY[domain]:
        family = 'discovery_single' if kind[0] == 'single' else 'discovery_pair'
        rows.append((_label(kind), family, mutant(spec, kind), False))
    for kind in HELD_OUT[domain]:
        function = mutant(spec, kind)
        rows.append((_label(kind), 'held_out', function, False))
        rows.append((_label(kind) + '-adaptive', 'adaptive', Adaptive(function), True))
    boundary = [item['value'] for item in pool if item['stratum'] == 'boundary']
    table = {cover._key(value): reference(spec, value) for value in boundary}

    def memorizer(value, table=table, spec=spec):
        key = cover._key(value)
        if key in table:
            return table[key]
        return corrupt(spec, None)
    rows.append(('memorizer-boundary', 'memorizer', memorizer, False))
    return rows


def _check(spec, function, values, learn):
    calls = 0
    property_arm = function is None
    if property_arm:
        return True, 0
    passed = True
    for value in values:
        calls += 1
        try:
            got = function(value)
        except (TypeError, ValueError):
            got = ('raised',)
        expect = reference(spec, value)
        if got != expect:
            passed = False
            if learn:
                function.learn(value, expect)
    return passed, calls


def _names(kinds):
    return [_label(kind) for kind in kinds]


def _label(kind):
    return '-'.join(kind)


def _blank():
    families = ('correct', 'discovery_single', 'discovery_pair', 'held_out', 'memorizer', 'adaptive')
    return {
        'false_accept': 0,
        'false_reject': 0,
        'abstain': 0,
        'accept_candidates': 0,
        'reject_candidates': 0,
        'executions': 0,
        'generation_seconds': 0.0,
        'families': {name: {'false_accept': 0, 'candidates': 0, 'abstain': 0} for name in families},
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    payload = evaluate()
    # Property checks do not compare with the interpreter. Score them apart.
    _score_property(payload)
    args.output.write_text(json.dumps(payload, indent=2) + '\n')
    print(json.dumps(_headline(payload), indent=2))


def _score_property(payload):
    """Replace the placeholder property arm with relation checks.

    The selector still spends the same budget. The decision does not use the
    reference output. This second pass is the property-based arm only.
    """
    for budget in BUDGETS:
        summary = _blank()
        for task in tasks():
            spec = task['spec']
            pool = cover.generate_pool(spec, POOL_SEED)
            started = time.perf_counter()
            selected = cover.select_stratified(pool, budget, POOL_SEED + 1)
            summary['generation_seconds'] += time.perf_counter() - started
            domain = spec['domain']
            candidates = _candidates(spec, pool, domain)
            for _name, family, function, _learn in candidates:
                summary['executions'] += len(selected)
                agrees = _property_candidate(spec, function, selected)
                if family == 'correct':
                    summary['accept_candidates'] += 1
                    summary['false_reject'] += int(not agrees)
                else:
                    summary['reject_candidates'] += 1
                    summary['false_accept'] += int(agrees)
                    summary['families'][family]['candidates'] += 1
                    summary['families'][family]['false_accept'] += int(agrees)
        summary['generation_seconds'] = round(summary['generation_seconds'], 6)
        payload['arms'][str(budget)]['property'] = summary


def _property_candidate(spec, function, values):
    for value in values:
        try:
            left = function(value)
            right = function(_pair(spec, value))
        except (TypeError, ValueError, AttributeError):
            return False
        if spec['domain'] == 'string' and type(value) is str:
            if type(left) is not dict:
                if right is None or type(right) is not dict:
                    continue
                return False
            if len(value + value) > spec['max_length']:
                if right is not None:
                    return False
                continue
            if type(right) is not dict or right.get('length') != 2 * left.get('length', -1):
                return False
            continue
        if left != right:
            return False
    return True


def _headline(payload):
    rows = {}
    for budget, arms in payload['arms'].items():
        rows[budget] = {}
        for name, summary in arms.items():
            held = summary['families']['held_out']
            rows[budget][name] = {
                'held_out_false_accept': held['false_accept'],
                'held_out_candidates': held['candidates'],
                'false_accept': summary['false_accept'],
                'false_reject': summary['false_reject'],
                'abstain': summary['abstain'],
                'executions': summary['executions'],
                'generation_seconds': summary['generation_seconds'],
            }
    return {'tasks': payload['task_count'], 'model_calls': 0, 'budgets': rows}


if __name__ == '__main__':
    main()
