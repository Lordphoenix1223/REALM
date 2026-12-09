#!/usr/bin/env python3
"""Choose a fixed number of tests by predicted obligation coverage.

Obligations are single input features and unordered pairs of features. A test
covers the obligations present in its own features. The selector does not
receive defect labels, candidate source, or expected outputs. Exact search is
used only when the combination count is small. Larger budgets use the classical
greedy maximum-coverage rule. This grants no execution authority.
"""
import itertools
import random
import unicodedata


FEATURES = (
    'empty', 'at_limit', 'over_limit', 'none_type', 'bool_type',
    'touch', 'overlap', 'format_char', 'compat', 'tie', 'edge',
    'multi', 'zero_amount', 'mixed_case',
)
EXACT_COMBINATION_LIMIT = 80000


def feature_set(spec, value):
    found = set()
    if value is None:
        found.add('none_type')
    if type(value) is bool:
        found.add('bool_type')
    domain = spec['domain']
    if domain == 'string':
        _string_features(spec, value, found)
    elif domain == 'intervals':
        _interval_features(spec, value, found)
    elif domain == 'graph':
        _graph_features(spec, value, found)
    elif domain == 'ledger':
        _ledger_features(spec, value, found)
    else:
        raise ValueError('unsupported domain')
    return frozenset(found)


def obligation_ids(feats):
    names = [name for name in FEATURES if name in feats]
    covered = set(names)
    covered.update('&'.join(pair) for pair in itertools.combinations(names, 2))
    return covered


def generate_pool(spec, seed):
    """Boundary probes, one realizable value per feature pair, then random values."""
    items = []
    seen = set()

    def add(value, stratum):
        try:
            key = _key(value)
        except (TypeError, ValueError):
            return
        if key in seen:
            return
        seen.add(key)
        items.append({'value': value, 'stratum': stratum, 'features': feature_set(spec, value)})

    for value in _boundaries(spec):
        add(value, 'boundary')
    for left, right in itertools.combinations(FEATURES, 2):
        value = _realize(spec, left, right)
        if value is not None:
            add(value, 'interaction')
    rng = random.Random(seed)
    for _ in range(12):
        add(_random_value(spec, rng), 'random')
    return items


def select_boundary(pool, budget):
    """Repeat boundary probes until the budget is spent.

    The remainder is not filled from interaction or random probes. Repeating a
    probe does not add a new obligation.
    """
    values = [item['value'] for item in pool if item['stratum'] == 'boundary']
    if not values or budget <= 0:
        return []
    return [values[index % len(values)] for index in range(budget)]


def select_stratified(pool, budget, seed):
    rng = random.Random(seed)
    chosen = []
    for stratum in ('boundary', 'interaction', 'random'):
        group = [item['value'] for item in pool if item['stratum'] == stratum]
        rng.shuffle(group)
        share = budget // 3 + (1 if stratum == 'interaction' and budget % 3 else 0)
        chosen.extend(group[:share])
    return _fill(chosen, pool, budget)


def select_greedy(pool, budget, tie_seed=0):
    return [item['value'] for item in _greedy_items(pool, budget, tie_seed)]


def select_exact(pool, budget):
    count = len(pool)
    if budget > count or _combinations(count, budget) > EXACT_COMBINATION_LIMIT:
        return None
    best = None
    best_size = -1
    for combo in itertools.combinations(range(count), budget):
        covered = set()
        for index in combo:
            covered |= obligation_ids(pool[index]['features'])
        if len(covered) > best_size:
            best_size = len(covered)
            best = combo
    return [pool[index]['value'] for index in best]


def select_mutation(pool, budget, kills, tie_seed=0):
    """Greedy coverage of a supplied kill matrix.

    `kills(index)` returns the set of discovery-defect identifiers that pool
    item `index` detects. Held-out identifiers must not be included by the caller.
    """
    rng = random.Random(tie_seed)
    available = list(range(len(pool)))
    rng.shuffle(available)
    remaining = set()
    table = {}
    for index in available:
        table[index] = set(kills(index))
        remaining |= table[index]
    chosen = []
    while len(chosen) < budget and available and remaining:
        best = max(available, key=lambda index: len(table[index] & remaining))
        if not (table[best] & remaining):
            break
        chosen.append(pool[best]['value'])
        remaining -= table[best]
        available.remove(best)
    leftovers = [pool[index]['value'] for index in available]
    return _fill(chosen, [{'value': value} for value in leftovers], budget)


def _greedy_items(pool, budget, tie_seed):
    available = list(pool)
    random.Random(tie_seed).shuffle(available)
    covered = set()
    chosen = []
    while len(chosen) < budget and available:
        best = max(available, key=lambda item: len(obligation_ids(item['features']) - covered))
        gain = obligation_ids(best['features']) - covered
        if not gain and chosen:
            break
        chosen.append(best)
        covered |= obligation_ids(best['features'])
        available.remove(best)
    return chosen + [item for item in available if item not in chosen][:max(0, budget - len(chosen))]


def _fill(chosen, pool, budget):
    values = list(chosen)
    have = {_key(value) for value in values}
    for item in pool:
        if len(values) >= budget:
            break
        value = item['value'] if type(item) is dict else item
        key = _key(value)
        if key in have:
            continue
        have.add(key)
        values.append(value)
    return values[:budget]


def _combinations(count, budget):
    if budget < 0 or count < budget:
        return 0
    result = 1
    for index in range(budget):
        result = result * (count - index) // (index + 1)
    return result


def _key(value):
    import json
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _boundaries(spec):
    domain = spec['domain']
    if domain == 'string':
        limit = spec['max_length']
        return ['', 'a' * limit, 'a' * (limit + 1), None, True, 'q', '\ufb01']
    if domain == 'intervals':
        limit = spec['max_items']
        return [[], [[0, 1], [1, 2]], [[0, 1]] * limit, [[0, 1]] * (limit + 1), None, True]
    if domain == 'graph':
        limit = spec['max_nodes']
        names = [chr(ord('a') + index) for index in range(limit)]
        return [
            {'nodes': [], 'edges': []},
            {'nodes': names, 'edges': []},
            {'nodes': names + ['z'], 'edges': []},
            {'nodes': ['b', 'a'], 'edges': []},
            None,
            True,
        ]
    limit = spec['max_rows']
    row = {'category': 'A', 'amount': 1}
    return [[], [dict(row) for _ in range(limit)], [dict(row) for _ in range(limit + 1)], None, True]


def _realize(spec, left, right):
    needed = {left, right}
    domain = spec['domain']
    if domain == 'string':
        return _realize_string(spec, needed)
    if domain == 'intervals':
        return _realize_intervals(spec, needed)
    if domain == 'graph':
        return _realize_graph(spec, needed)
    return _realize_ledger(spec, needed)


def _realize_string(spec, needed):
    limit = spec['max_length']
    if not needed <= {'empty', 'at_limit', 'over_limit', 'format_char', 'compat', 'none_type', 'bool_type'}:
        return None
    if 'none_type' in needed or 'bool_type' in needed or 'empty' in needed and len(needed) > 1:
        return None
    if 'empty' in needed:
        return ''
    marker = ''
    if 'format_char' in needed:
        marker += '\u200d'
    if 'compat' in needed:
        marker += '\ufb01'
    if 'over_limit' in needed:
        return 'a' * limit + (marker or 'a')
    if 'at_limit' in needed:
        if len(marker) > limit:
            return None
        return 'a' * (limit - len(marker)) + marker
    return marker or None


def _realize_intervals(spec, needed):
    if not needed <= {'empty', 'at_limit', 'over_limit', 'touch', 'overlap', 'none_type', 'bool_type'}:
        return None
    if 'none_type' in needed or 'bool_type' in needed or 'empty' in needed and len(needed) > 1:
        return None
    limit = spec['max_items']
    if 'empty' in needed:
        return []
    if 'touch' in needed and 'overlap' in needed:
        return None
    count = limit + 1 if 'over_limit' in needed else limit if 'at_limit' in needed else 2
    if 'touch' in needed:
        spans = [[index, index + 1] for index in range(count)]
        if spans and spans[-1][1] <= spec['high']:
            return spans
        return None
    if 'overlap' in needed:
        return [[0, 2]] * count
    if 'over_limit' in needed:
        return [[0, 1]] * (limit + 1)
    if 'at_limit' in needed:
        return [[0, 1]] * limit
    return None


def _realize_graph(spec, needed):
    if not needed <= {'empty', 'at_limit', 'over_limit', 'tie', 'edge', 'none_type', 'bool_type'}:
        return None
    if 'none_type' in needed or 'bool_type' in needed or 'empty' in needed and len(needed) > 1:
        return None
    limit = spec['max_nodes']
    if 'empty' in needed:
        return {'nodes': [], 'edges': []}
    count = limit + 1 if 'over_limit' in needed else limit if 'at_limit' in needed else 2
    names = [chr(ord('a') + index) for index in range(count)]
    if 'tie' in needed:
        names = list(reversed(names))
    edges = []
    if 'edge' in needed and len(names) >= 2:
        edges = [[names[-1], names[0]]] if 'tie' in needed else [[names[0], names[1]]]
    return {'nodes': names, 'edges': edges}


def _realize_ledger(spec, needed):
    if not needed <= {'empty', 'at_limit', 'over_limit', 'multi', 'zero_amount', 'mixed_case', 'none_type', 'bool_type'}:
        return None
    if 'none_type' in needed or 'bool_type' in needed or 'empty' in needed and len(needed) > 1:
        return None
    limit = spec['max_rows']
    if 'empty' in needed:
        return []
    count = limit + 1 if 'over_limit' in needed else limit if 'at_limit' in needed else 2
    if 'multi' in needed:
        count = max(count, 2)
    rows = []
    for index in range(count):
        category = 'Ab' if 'mixed_case' in needed and index % 2 == 0 else 'B'
        amount = 0 if 'zero_amount' in needed and index == 0 else 1
        rows.append({'category': category, 'amount': amount})
    return rows


def _random_value(spec, rng):
    domain = spec['domain']
    if domain == 'string':
        alphabet = ['a', 'b', 'q', '\u200d', '\ufb01']
        return ''.join(rng.choice(alphabet) for _ in range(rng.randint(0, min(8, spec['max_length']))))
    if domain == 'intervals':
        count = rng.randint(1, min(4, spec['max_items']))
        return [[index, index + 1] for index in range(count)]
    if domain == 'graph':
        count = rng.randint(1, spec['max_nodes'])
        names = [chr(ord('a') + index) for index in range(count)]
        rng.shuffle(names)
        edges = [[names[0], names[1]]] if count > 1 and rng.randrange(2) else []
        return {'nodes': names, 'edges': edges}
    count = rng.randint(1, min(3, spec['max_rows']))
    return [{'category': rng.choice(['A', 'Ab', 'b']), 'amount': rng.choice([0, 1, -1])} for _ in range(count)]


def _string_features(spec, value, found):
    if type(value) is not str:
        return
    if value == '':
        found.add('empty')
    if len(value) == spec['max_length']:
        found.add('at_limit')
    if len(value) > spec['max_length']:
        found.add('over_limit')
    if any(char in '\u200d\ufe0f' for char in value):
        found.add('format_char')
    if any(unicodedata.normalize('NFKC', char) != char for char in value):
        found.add('compat')


def _interval_features(spec, value, found):
    if type(value) is not list:
        return
    if value == []:
        found.add('empty')
    if len(value) == spec['max_items']:
        found.add('at_limit')
    if len(value) > spec['max_items']:
        found.add('over_limit')
    spans = []
    for pair in value:
        if type(pair) is list and len(pair) == 2 and all(type(item) is int for item in pair):
            spans.append(pair)
    spans.sort()
    for previous, current in zip(spans, spans[1:]):
        if current[0] == previous[1]:
            found.add('touch')
        if current[0] < previous[1]:
            found.add('overlap')


def _graph_features(spec, value, found):
    if type(value) is not dict or 'nodes' not in value:
        return
    nodes = value.get('nodes')
    if type(nodes) is not list:
        return
    if nodes == []:
        found.add('empty')
    if len(nodes) == spec['max_nodes']:
        found.add('at_limit')
    if len(nodes) > spec['max_nodes']:
        found.add('over_limit')
    if type(nodes) is list and nodes != sorted(nodes):
        found.add('tie')
    if value.get('edges'):
        found.add('edge')


def _ledger_features(spec, value, found):
    if type(value) is not list:
        return
    if value == []:
        found.add('empty')
    if len(value) == spec['max_rows']:
        found.add('at_limit')
    if len(value) > spec['max_rows']:
        found.add('over_limit')
    if len(value) >= 2:
        found.add('multi')
    for row in value:
        if type(row) is not dict:
            continue
        if row.get('amount') == 0:
            found.add('zero_amount')
        category = row.get('category')
        if type(category) is str and any(char.isupper() for char in category) and any(char.islower() for char in category):
            found.add('mixed_case')
