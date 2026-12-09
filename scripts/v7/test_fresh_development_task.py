"""Controls for explicit development task selection, never native admission."""
import importlib
import json
import platform
from pathlib import Path
import tempfile
import unittest

import coding_worker as worker
import verify_coding_development as auditor


class FreshTaskControls(unittest.TestCase):
    def setUp(self):
        importlib.reload(worker)

    def tearDown(self):
        importlib.reload(worker)

    def select(self, name):
        p = Path(__file__).parent / 'fresh_tasks' / (name + '.definition.json')
        worker.configure_development_task(p, worker.digest(p.read_bytes()))
        return worker.contract()['development_task']

    def test_default_native_import_retains_original_contract(self):
        self.assertIsNone(worker.DEVELOPMENT_TASK)
        self.assertNotIn('development_task', worker.contract())
        self.assertIn('Repair totals.py', worker.DESCRIPTION)

    def test_wrong_pin_cannot_mutate_task(self):
        old = worker.contract()
        p = Path(__file__).parent / 'fresh_tasks/casefold-clear.definition.json'
        with self.assertRaisesRegex(ValueError, 'pin differs'):
            worker.configure_development_task(p, '0' * 64)
        self.assertEqual(worker.contract(), old)

    def test_casefold_and_zero_semantics_have_independent_oracles(self):
        profile = self.select('casefold-clear')
        rows = [{'category': ' Straße ', 'amount': 5}, {'category': 'STRASSE', 'amount': -5}]
        expected = {'totals': [], 'net': 0}
        self.assertEqual(worker.expected(rows), expected)
        self.assertEqual(auditor.oracle(rows, profile), expected)
        self.assertEqual(len(auditor.cases(7, profile)), 19)

    def test_nfc_preserves_case_and_zero(self):
        profile = self.select('nfc-retain')
        rows = [{'category': 'e\u0301', 'amount': 0}, {'category': 'é', 'amount': 2},
                {'category': 'A', 'amount': 0}, {'category': 'a', 'amount': 3}]
        expected = {'totals': [{'category': 'A', 'amount': 0}, {'category': 'a', 'amount': 3},
                               {'category': 'é', 'amount': 2}], 'net': 5}
        self.assertEqual(worker.expected(rows), expected)
        self.assertEqual(auditor.oracle(rows, profile), expected)

    def test_definition_cannot_select_code_or_paths(self):
        p = Path(__file__).parent / 'fresh_tasks/casefold-clear.definition.json'
        data = json.loads(p.read_bytes()); data['module'] = '/tmp/evil.py'
        with tempfile.TemporaryDirectory() as tmp:
            q = Path(tmp) / 'task.json'; q.write_bytes(worker.encoded(data))
            with self.assertRaisesRegex(ValueError, 'unsupported'):
                worker.configure_development_task(q, worker.digest(q.read_bytes()))
        self.assertIsNone(worker.DEVELOPMENT_TASK)


class FunctionalOracleControls(unittest.TestCase):
    def test_independent_algorithms_match_frozen_valid_and_invalid_cases(self):
        from development_task_oracles import expected
        for kind in ['interval-union', 'dependency-order', 'unicode-runs']:
            p = Path(__file__).parent / 'fresh_tasks' / (kind + '.definition.json')
            d = json.loads(p.read_bytes())
            for value in d['acceptance_inputs']:
                with self.subTest(kind=kind, value=value):
                    self.assertEqual(expected(kind, value), auditor.functional_oracle(kind, value))

    def test_fixed_counterexamples_not_just_oracle_agreement(self):
        from development_task_oracles import expected
        for oracle in [expected, auditor.functional_oracle]:
            self.assertEqual(oracle('interval-union', [[0,2],[2,4]]), {'intervals':[[0,4]],'covered':4})
            self.assertIsNone(oracle('interval-union', [[True,2]]))
            self.assertEqual(oracle('dependency-order', {'nodes':['z','b','a'],'edges':[['a','z']]}), {'order':['a','b','z']})
            self.assertIsNone(oracle('dependency-order', {'nodes':['a'],'edges':[['a','a']]}))
            self.assertEqual(oracle('unicode-runs', 'aab'), {'runs':[{'text':'a','count':2},{'text':'b','count':1}],'length':3})
            self.assertIsNone(oracle('unicode-runs', False))


class HeldOutSchedule(unittest.TestCase):
    def setUp(self):
        importlib.reload(worker)

    def tearDown(self):
        importlib.reload(worker)

    def test_frozen_descriptions_do_not_contradict_their_oracles(self):
        from development_task_oracles import specification_conflicts
        folder = Path(__file__).parent / 'fresh_tasks'
        for path in sorted(folder.glob('*.definition.json')):
            with self.subTest(path=path.name):
                self.assertEqual(specification_conflicts(json.loads(path.read_bytes())), [])

    def test_contradictory_description_is_refused_before_task_mutation(self):
        from development_task_oracles import specification_conflicts
        path = Path(__file__).parent / 'fresh_tasks' / 'unicode-runs.definition.json'
        task = json.loads(path.read_bytes())
        task['description'] = 'Always casefold each run before counting. ' + task['description']
        self.assertTrue(specification_conflicts(task))
        before = worker.contract()
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / 'task.json'
            raw = worker.encoded(task)
            target.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, 'contradicts the executable oracle'):
                worker.configure_development_task(target, worker.digest(raw))
        self.assertEqual(worker.contract(), before)

    def test_functional_schedule_adds_cases_the_published_list_accepts_wrongly(self):
        from development_task_oracles import expected, held_out_cases
        kind = 'interval-union'
        path = Path(__file__).parent / 'fresh_tasks' / (kind + '.definition.json')
        definition = json.loads(path.read_bytes())
        worker.configure_development_task(path, worker.digest(path.read_bytes()))
        published = definition['acceptance_inputs']
        scheduled = worker.check_cases(20261031)
        self.assertEqual(scheduled[:len(published)], published)
        self.assertEqual(scheduled[len(published):], held_out_cases(kind, 20261031, published))
        self.assertEqual(scheduled, auditor.cases(20261031, worker.DEVELOPMENT_TASK))
        self.assertGreater(len(scheduled), len(published))

        def overfit(value):
            if type(value) is list and len(value) > 8:
                return None
            return expected(kind, value)

        self.assertTrue(all(overfit(value) == expected(kind, value) for value in published))
        self.assertTrue(any(overfit(value) != expected(kind, value) for value in scheduled))
        for value in scheduled:
            with self.subTest(value=value):
                self.assertEqual(expected(kind, value), auditor.functional_oracle(kind, value))

    def test_memorizer_of_the_public_seed_fails_a_sealed_seed(self):
        import stat
        from development_task_oracles import case_key, expected, held_out_cases
        from specification_schedule import seal_referee_seed
        kind = 'unicode-runs'
        path = Path(__file__).parent / 'fresh_tasks' / (kind + '.definition.json')
        published = json.loads(path.read_bytes())['acceptance_inputs']
        public = held_out_cases(kind, 20261031, published)
        table = {case_key(value): expected(kind, value) for value in published + public}

        def memorizer(value):
            if case_key(value) not in table:
                return {'runs': [{'text': '?', 'count': 1}], 'length': 1}
            result = table[case_key(value)]
            if result is None:
                raise ValueError('rejected')
            return result

        with tempfile.TemporaryDirectory() as temporary:
            referee = Path(temporary) / 'referee'
            seed = seal_referee_seed(referee, 7)
            record = referee / 'referee-seed.json'
            self.assertEqual(stat.S_IMODE(record.stat().st_mode), 0o600)
            self.assertNotEqual(seed, 20261031)
            private = held_out_cases(kind, seed, published)
        self.assertTrue(private)
        self.assertTrue(any(case_key(value) not in table for value in private))
        self.assertTrue(all(case_key(value) in table for value in public))
        self.assertTrue(all(expected(kind, value) is None or memorizer(value) == expected(kind, value)
                            for value in public))


@unittest.skipUnless(platform.system() == 'Darwin',
                     'macOS Seatbelt execution; hosted Linux sandbox remains refused')
class HeldOutExecution(unittest.TestCase):
    def setUp(self):
        importlib.reload(worker)

    def tearDown(self):
        importlib.reload(worker)

    def test_letter_q_rejection_passes_published_inputs_and_fails_the_referee_schedule(self):
        path = Path(__file__).parent / 'fresh_tasks' / 'unicode-runs.definition.json'
        worker.configure_development_task(path, worker.digest(path.read_bytes()))
        programs = {
            'totals.py': '''def summarize(value):
    if not isinstance(value, str) or len(value) > 256 or "q" in value:
        raise ValueError("rejected")
    runs = []
    for char in value:
        if runs and runs[-1]["text"] == char:
            runs[-1]["count"] += 1
        else:
            runs.append({"text": char, "count": 1})
    return {"runs": runs, "length": len(value)}
''',
            'report.py': '''import json, sys
from totals import summarize
try:
    print(json.dumps(summarize(json.load(sys.stdin))))
except (TypeError, ValueError):
    raise SystemExit(2)
''',
            'test_totals.py': '''import unittest
from totals import summarize
class Runs(unittest.TestCase):
    def test_example(self):
        self.assertEqual(summarize("aab")["length"], 3)
    def test_rejects_non_string(self):
        with self.assertRaises(ValueError):
            summarize(None)
if __name__ == "__main__":
    unittest.main()
'''}
        def run(programs):
            with tempfile.TemporaryDirectory() as temporary:
                candidate = Path(temporary) / 'candidate'
                candidate.mkdir(mode=0o700)
                for name, text in programs.items():
                    item = candidate / name
                    item.write_text(text)
                    item.chmod(0o600)
                return worker.check(worker.Sandbox(candidate), 20261031)

        report = run(programs)
        self.assertFalse(report['passed'])
        published = json.loads(path.read_bytes())['acceptance_inputs']
        self.assertTrue(all(row['passed'] for row in report['independent_cases'][:len(published)]))
        self.assertTrue(any(not row['passed'] for row in report['independent_cases'][len(published):]))
        correct = dict(programs)
        correct['totals.py'] = programs['totals.py'].replace(' or "q" in value', '')
        self.assertTrue(run(correct)['passed'])


if __name__ == '__main__':
    unittest.main()
