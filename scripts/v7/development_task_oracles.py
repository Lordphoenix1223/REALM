"""Bounded functional-task Worker oracles. Never native semantics/authority.

The transcript auditor deliberately uses different algorithms, not this module.
"""
import heapq
import json
import random
import re


def expected(kind, value):
    try:
        if kind == 'interval-union':
            if type(value) is not list or len(value) > 32:
                return None
            ranges = []
            for pair in value:
                if (type(pair) is not list or len(pair) != 2 or
                        any(type(n) is not int or not -100 <= n <= 100 for n in pair) or
                        pair[0] >= pair[1]):
                    return None
                ranges.append(pair[:])
            merged = []
            for lo, hi in sorted(ranges):
                if merged and lo <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], hi)
                else:
                    merged.append([lo, hi])
            return {'intervals': merged, 'covered': sum(b-a for a, b in merged)}
        if kind == 'dependency-order':
            if type(value) is not dict or set(value) != {'nodes', 'edges'}:
                return None
            nodes, edges = value['nodes'], value['edges']
            if (type(nodes) is not list or len(nodes) > 7 or
                    any(type(n) is not str or not n for n in nodes) or
                    len(set(nodes)) != len(nodes) or type(edges) is not list):
                return None
            followers = {n: set() for n in nodes}; degree = dict.fromkeys(nodes, 0)
            for e in edges:
                if type(e) is not list or len(e) != 2 or any(type(n) is not str or n not in degree for n in e):
                    return None
                a, b = e
                if b in followers[a]:
                    return None
                followers[a].add(b); degree[b] += 1
            queue = [n for n in nodes if degree[n] == 0]; heapq.heapify(queue); order = []
            while queue:
                n = heapq.heappop(queue); order.append(n)
                for other in followers[n]:
                    degree[other] -= 1
                    if degree[other] == 0:
                        heapq.heappush(queue, other)
            return {'order': order} if len(order) == len(nodes) else None
        if kind == 'unicode-runs':
            if type(value) is not str or len(value) > 256:
                return None
            runs = []
            for char in value:
                if runs and runs[-1]['text'] == char:
                    runs[-1]['count'] += 1
                else:
                    runs.append({'text': char, 'count': 1})
            return {'runs': runs, 'length': len(value)}
    except (TypeError, ValueError):
        return None
    raise ValueError('unsupported functional task')


def case_key(value):
    """Canonical identity for one referee input. Not an authorization."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def held_out_cases(kind, seed, published):
    """Referee inputs that the published acceptance list does not already contain.

    The fixed inputs are obligations stated by the task definitions: limits above
    the largest published example, and code points the published strings never
    use. The seeded inputs repeat those obligations with fresh parameters so a
    program cannot pass by memorizing one literal. This does not establish
    complete observation or execution authority.
    """
    if kind not in ('interval-union', 'dependency-order', 'unicode-runs'):
        raise ValueError('unsupported functional task')
    if type(seed) is not int or not 0 <= seed < 2 ** 128:
        raise ValueError('bounded seed required')
    if type(published) is not list:
        raise ValueError('published cases required')
    selected = []
    seen = {case_key(item) for item in published}
    for item in _fixed_held_out(kind) + _seeded_held_out(kind, seed):
        key = case_key(item)
        if key in seen:
            continue
        seen.add(key)
        selected.append(item)
    return selected


def _fixed_held_out(kind):
    if kind == 'unicode-runs':
        return [
            'q',
            '\u00df',
            '\ufb01',
            '\u2764\ufe0f',
            'a\u200db',
            '\U0001f468\u200d\U0001f469\u200d\U0001f467\u200d\U0001f466',
        ]
    if kind == 'interval-union':
        return [
            [[0, 1], [1, 2]],
            [[-100, 100]],
            [[index, index + 1] for index in range(9)],
            [[0, 1]] * 32,
            [[0, 1]] * 33,
        ]
    return [
        {'nodes': ['b', 'a'], 'edges': []},
        {'nodes': list('abcdef'), 'edges': []},
        {'nodes': list('abcdefgh'), 'edges': []},
    ]


def _seeded_held_out(kind, seed):
    rng = random.Random(seed)
    if kind == 'unicode-runs':
        alphabet = ['q', 'z', '\u00df', '\ufb01', '\u200d', '\ufe0f', 'a', 'b']
        return [
            'q' + rng.choice(['a', 'b', 'z']),
            '\ufb01' + rng.choice(['a', 'q']),
            rng.choice(['a', 'b', 'q']) + '\u200d' + rng.choice(['a', 'b', 'z']),
            '\u2764\ufe0f' + rng.choice(['a', 'q']),
        ]
    if kind == 'interval-union':
        start = rng.randint(-40, 20)
        return [
            [[start + index, start + index + 1] for index in range(9)],
            [[rng.randint(0, 3), rng.randint(4, 7)]] * 33,
        ]
    names = [chr(ord('a') + index) for index in range(8)]
    six = rng.sample(names, 6)
    return [
        {'nodes': six, 'edges': []},
        {'nodes': names, 'edges': []},
    ]


def specification_conflicts(task):
    """Explicit description statements that contradict the executable oracle.

    High-precision phrases only. A description that is merely vague is not
    reported here; the caller keeps its existing refusal for unsupported
    requests. This does not interpret arbitrary natural language.
    """
    if type(task) is not dict or type(task.get('description')) is not str:
        raise ValueError('task description required')
    description = task['description']
    found = []
    if task.get('schema') == 'realm.fresh-functional-task.v1':
        kind = task.get('kind')
        if kind == 'unicode-runs':
            if _requires(description, r'casefold'):
                found.append('description requires casefold; unicode-runs keeps code points')
            if _requires(description, r'grapheme clusters as (?:single|one)|merge graphemes|sort the runs'):
                found.append('description requires grapheme merging or sorted runs')
            if _requires(description, r'normali[sz]e to nfc|apply nfc|compatibility normali'):
                found.append('description requires Unicode normalization')
        elif kind == 'interval-union':
            if re.search(r'(?i)do not merge touching|must not merge|closed intervals|inclusive intervals', description):
                found.append('description contradicts half-open overlapping-or-touching merge')
            if _requires(description, r'bool(?:ean)?s? (?:are|is) (?:allowed|valid)|accept bool'):
                found.append('description allows boolean endpoints')
            if _requires(description, r'at most\s*64|more than 32 intervals|up to 64 intervals'):
                found.append('description relaxes the 32-interval limit')
        elif kind == 'dependency-order':
            if _requires(description, r'any topological|any valid order|preserve input order|input node order'):
                found.append('description contradicts lexicographically smallest order')
            if _requires(description, r'cycles are valid|allow cycles|self-loops are valid'):
                found.append('description allows cycles')
            if _requires(description, r'at most\s*9 nodes|more than 7 nodes|up to 8 nodes'):
                found.append('description relaxes the 7-node limit')
    elif task.get('schema') == 'realm.fresh-development-task.v1':
        if task.get('normalization') == 'casefold' and _prohibits(description, r'casefold'):
            found.append('description prohibits casefold; ledger oracle casefolds')
        if task.get('normalization') == 'nfc' and _prohibits(description, r'\bnfc\b|normali[sz]'):
            found.append('description prohibits NFC; ledger oracle applies NFC')
        if task.get('omit_zero') is True and _requires(description, r'retain zero|keep zero|including zero|preserve zero'):
            found.append('description retains zero balances; oracle omits them')
        if task.get('omit_zero') is False and _requires(description, r'omit zero|drop zero|omit categories whose final balance is zero'):
            found.append('description omits zero balances; oracle retains them')
    return found


def _sentences(description):
    return [part.strip() for part in re.split(r'[.!?]+', description) if part.strip()]


def _requires(description, pattern):
    for sentence in _sentences(description):
        if re.search(pattern, sentence, re.I) and not _negates(sentence, pattern):
            return True
    return False


def _prohibits(description, pattern):
    return any(_negates(sentence, pattern) for sentence in _sentences(description))


def _negates(sentence, pattern):
    return re.search(
        r"(?i)(?:do not|don't|never|must not|without)\b(?:\W+\w+){0,8}\W+(?:" + pattern + r')',
        sentence,
    ) is not None
