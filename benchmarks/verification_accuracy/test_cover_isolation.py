"""The coverage comparison must score each arm on a fresh candidate."""
import unittest

import cover_eval


class IsolationTests(unittest.TestCase):
    def test_budget_eight_greedy_has_no_false_accept_after_isolation(self):
        row = cover_eval.evaluate()['arms']['8']['obligation_greedy']
        self.assertEqual(row['false_reject'], 0)
        self.assertEqual(row['false_accept'], 0)
        self.assertEqual(row['families']['held_out']['false_accept'], 0)
        self.assertEqual(row['families']['adaptive']['false_accept'], 0)


if __name__ == '__main__':
    unittest.main()
