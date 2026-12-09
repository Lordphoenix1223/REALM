#!/usr/bin/env python3
"""Generate referee inputs from a structured domain specification.

The generator knows domains, limits, and boundary operators. It does not contain
expected outputs, task identifiers, or candidate source. A seed sealed in the
referee directory is not an input to the candidate. Authority remains NONE.
"""
import json
import os
import random
import stat


UNIVERSE = ['q', 'z', '\u00df', '\ufb01', 'a\u200db', '\u2764\ufe0f', 'a', 'b', '\u00e9']
BUDGET = 16


def case_key(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def spec_for_kind(kind):
    """Domain limits already enforced by the frozen functional oracles."""
    if kind == 'unicode-runs':
        return {'domain': 'string', 'max_length': 256}
    if kind == 'interval-union':
        return {'domain': 'intervals', 'max_items': 32, 'low': -100, 'high': 100}
    if kind == 'dependency-order':
        return {'domain': 'graph', 'max_nodes': 7}
    raise ValueError('unsupported functional task')


def held_out_for_kind(kind, seed, published):
    spec = spec_for_kind(kind)
    return schedule(spec, seed, published, strategy='realm', budget=None)


def seal_referee_seed(directory, seed=None):
    """Persist a referee seed outside the candidate tree.

    The returned integer is the verification seed. Callers must not place it on
    the candidate's stdin or in the candidate directory.
    """
    if seed is None:
        seed = secrets_seed()
    if type(seed) is not int or not 0 <= seed < 2 ** 128:
        raise ValueError('bounded referee seed required')
    directory.mkdir(mode=0o700, exist_ok=True)
    os.chmod(directory, 0o700)
    path = directory / 'referee-seed.json'
    payload = json.dumps({'schema': 'realm.referee-seed.v1', 'seed': seed, 'authority': 'NONE'},
                         separators=(',', ':')).encode()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    if stat.S_IMODE(path.stat().st_mode) != 0o600:
        raise ValueError('referee seed record is not private')
    return seed


def secrets_seed():
    import secrets
    return secrets.randbits(128)


def schedule(spec, seed, published, strategy, budget=BUDGET):
    if type(seed) is not int or not 0 <= seed < 2 ** 128:
        raise ValueError('bounded seed required')
    if type(published) is not list:
        raise ValueError('published cases required')
    rng = random.Random(seed)
    if strategy == 'boundary':
        raw = boundaries(spec, published)
    elif strategy == 'random':
        raw = [random_value(spec, rng, allow_invalid=True) for _ in range(budget)]
    elif strategy == 'metamorphic':
        raw = metamorphic_values(spec, rng, budget)
    elif strategy == 'mutation':
        raw = mutation_values(spec, rng, budget)
    elif strategy == 'realm':
        raw = boundaries(spec, published) + metamorphic_values(spec, rng, 8) + mutation_values(spec, rng, 8)
        raw += [random_value(spec, rng, allow_invalid=True) for _ in range(8)]
    else:
        raise ValueError('unsupported generation strategy')
    selected = dedupe(raw, published)
    if budget is None:
        return selected
    return fill(spec, rng, selected, budget, published)


def boundaries(spec, published):
    domain = spec['domain']
    if domain == 'string':
        limit = spec['max_length']
        unseen = [symbol for symbol in UNIVERSE if not _published_contains(published, symbol)][:4]
        return ['', 'a' * limit, 'a' * (limit + 1), None, True, 0, []] + unseen
    if domain == 'intervals':
        low, high, limit = spec['low'], spec['high'], spec['max_items']
        width = _largest_list(published)
        longer = min(limit, width + 1)
        return [
            [],
            [[low, low + 1]],
            [[high - 1, high]],
            [[low, high]],
            [[0, 1], [1, 2]],
            [[index, index + 1] for index in range(longer)],
            [[0, 1]] * limit,
            [[0, 1]] * (limit + 1),
            [[True, 2]],
            [[low, high + 1]],
            None,
        ]
    if domain == 'graph':
        limit = spec['max_nodes']
        width = _largest_node_count(published)
        longer = min(limit, max(width + 1, 2))
        names = [chr(ord('a') + index) for index in range(longer)]
        return [
            {'nodes': [], 'edges': []},
            {'nodes': ['b', 'a'], 'edges': []},
            {'nodes': names, 'edges': []},
            {'nodes': [chr(ord('a') + index) for index in range(limit + 1)], 'edges': []},
            {'nodes': ['a'], 'edges': [['a', 'a']]},
            None,
        ]
    if domain == 'ledger':
        limit = spec['max_rows']
        row = {'category': 'A', 'amount': 1}
        return [
            [],
            [row],
            [dict(row) for _ in range(limit)],
            [dict(row) for _ in range(limit + 1)],
            [{'category': 'A', 'amount': True}],
            [{'category': '', 'amount': 1}],
            None,
        ]
    raise ValueError('unsupported domain')


def random_value(spec, rng, allow_invalid=False):
    if allow_invalid and rng.randrange(4) == 0:
        return rng.choice([None, True, 0, [], {}])
    domain = spec['domain']
    if domain == 'string':
        alphabet = ['a', 'b', 'q', '\u00df', '\u00e9']
        return ''.join(rng.choice(alphabet) for _ in range(rng.randint(0, min(12, spec['max_length']))))
    if domain == 'intervals':
        count = rng.randint(1, min(6, spec['max_items']))
        cursor = rng.randint(spec['low'], spec['high'] - 1)
        spans = []
        for _ in range(count):
            if cursor >= spec['high']:
                break
            end = min(spec['high'], cursor + rng.randint(1, 4))
            if end <= cursor:
                break
            spans.append([cursor, end])
            cursor = end
        return spans
    if domain == 'graph':
        count = rng.randint(1, spec['max_nodes'])
        names = rng.sample([chr(ord('a') + index) for index in range(8)], count) if count <= 8 else []
        ordered = sorted(names)
        edges = [[ordered[index], ordered[index + 1]] for index in range(len(ordered) - 1)]
        rng.shuffle(names)
        rng.shuffle(edges)
        return {'nodes': names, 'edges': edges}
    count = rng.randint(1, min(4, spec['max_rows']))
    return [{'category': rng.choice(['A', 'a', ' Straße ', '\u00e9', 'e\u0301']),
             'amount': rng.randint(-3, 3)} for _ in range(count)]


def metamorphic_values(spec, rng, budget):
    values = []
    while len(values) < budget:
        base = random_value(spec, rng, allow_invalid=False)
        values.append(base)
        values.append(_transform(spec, base))
    return values[:budget]


def mutation_values(spec, rng, budget):
    values = []
    while len(values) < budget:
        base = random_value(spec, rng, allow_invalid=False)
        values.append(_mutate(spec, base, rng))
    return values


def dedupe(values, published):
    seen = {case_key(item) for item in published}
    selected = []
    for item in values:
        try:
            key = case_key(item)
        except (TypeError, ValueError):
            continue
        if key in seen:
            continue
        seen.add(key)
        selected.append(item)
    return selected


def fill(spec, rng, selected, budget, published):
    guard = 0
    while len(selected) < budget and guard < budget * 30:
        guard += 1
        selected = dedupe(selected + [random_value(spec, rng, allow_invalid=True)], published)
    return selected[:budget]


def _transform(spec, value):
    domain = spec['domain']
    if domain == 'string' and type(value) is str:
        return value + value
    if domain == 'intervals' and type(value) is list:
        return list(reversed(value))
    if domain == 'graph' and type(value) is dict:
        return {'nodes': list(reversed(value.get('nodes', []))), 'edges': list(reversed(value.get('edges', [])))}
    if domain == 'ledger' and type(value) is list:
        return list(reversed(value))
    return value


def _mutate(spec, value, rng):
    domain = spec['domain']
    if domain == 'string' and type(value) is str:
        if rng.randrange(2) == 0:
            return value + 'q'
        return 'a' * (spec['max_length'] + 1)
    if domain == 'intervals' and type(value) is list:
        if rng.randrange(2) == 0:
            return value + [[spec['low'], spec['high'] + 1]]
        return [[0, 1]] * (spec['max_items'] + 1)
    if domain == 'graph' and type(value) is dict:
        nodes = list(value.get('nodes', [])) + [chr(ord('a') + index) for index in range(spec['max_nodes'] + 1)]
        return {'nodes': nodes[:spec['max_nodes'] + 1], 'edges': []}
    if domain == 'ledger' and type(value) is list:
        return value + [{'category': 'A', 'amount': True}]
    return None


def _published_contains(published, symbol):
    return any(type(item) is str and symbol in item for item in published)


def _largest_list(published):
    sizes = [len(item) for item in published if type(item) is list]
    return max(sizes) if sizes else 0


def _largest_node_count(published):
    sizes = [len(item['nodes']) for item in published
             if type(item) is dict and type(item.get('nodes')) is list]
    return max(sizes) if sizes else 0
