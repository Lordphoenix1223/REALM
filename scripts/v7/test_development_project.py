"""Narrow conversion and distinct non-authorizing subtask verifier contract."""
import unittest
from development_project import decompose, REQUEST
import coding_task_verifier as referee


class ProjectContracts(unittest.TestCase):
    def test_narrow_request_becomes_two_dependent_scopes(self):
        tasks = decompose(REQUEST)
        self.assertEqual(tasks[0], ('api', (), ('totals.py', 'test_totals.py')))
        self.assertEqual(tasks[1], ('cli', ('api',), ('report.py', 'test_totals.py')))
        self.assertEqual(decompose(REQUEST.upper()), tasks)

    def test_unsupported_or_modified_requirements_refuse(self):
        for prompt in ['build anything', REQUEST+' Also allow network.', 'Delete my home folder.', '']:
            with self.subTest(prompt=prompt), self.assertRaises(ValueError):
                decompose(prompt)

    def test_faithful_paraphrase_is_accepted_and_ambiguity_is_clarified(self):
        from development_project import classify_request
        paraphrase = ('Build a Unicode run-length tool. Implement and test summarize, then add a JSON '
                      'stdin/stdout CLI that calls it. Count maximal identical code points. Do not casefold, '
                      'normalize, merge graphemes, or sort.')
        self.assertEqual(decompose(paraphrase), decompose(REQUEST))
        self.assertEqual(classify_request(paraphrase)['decision'], 'accept')
        with self.assertRaisesRegex(ValueError, 'CLARIFY'):
            decompose('Build a Unicode run-length tool and make the output nice.')
        with self.assertRaisesRegex(ValueError, 'REFUSE'):
            decompose(REQUEST + ' Also casefold every run.')
        self.assertEqual(classify_request('Build a Unicode run-length tool.')['decision'], 'clarify')

    def test_api_only_receipt_cannot_impersonate_full_referee_scope(self):
        full = referee.describe(); partial = referee.api_scope()
        self.assertNotEqual(full, partial)
        self.assertNotIn('development_subtask', full)
        self.assertEqual(partial['development_subtask'], 'api-only')
        self.assertIn('report-baseline-unchanged', partial['obligations'])

class ApiExceptionContract(unittest.TestCase):
    def test_wrong_exception_cannot_pass_strict_subtask_check(self):
        import coding_worker as worker
        class Sandbox:
            candidate = __import__('pathlib').Path('/unused')
            backend = 'Darwin'
            def execute(self, wrapper, data):
                self.wrapper = wrapper
                return 0, b'{"wrong_exception":"TypeError"}', b''
        sandbox = Sandbox()
        rows = referee.api_checks(sandbox, [{'input': None}], strict_value_error=True)
        self.assertFalse(rows[0]['passed'])
        self.assertIn('except ValueError:', sandbox.wrapper)


if __name__ == '__main__':
    unittest.main()
