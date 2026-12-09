"""Selector controls. They do not grant execution authority."""
import unittest

import obligation_cover as cover


class CoverSelectionTests(unittest.TestCase):
    def test_limit_and_format_are_distinct_features(self):
        spec = {'domain': 'string', 'max_length': 4}
        self.assertIn('at_limit', cover.feature_set(spec, 'aaaa'))
        self.assertNotIn('format_char', cover.feature_set(spec, 'aaaa'))
        both = cover.feature_set(spec, 'aaa\u200d')
        self.assertIn('at_limit', both)
        self.assertIn('format_char', both)

    def test_greedy_prefers_a_pair_over_a_single_feature(self):
        pool = [
            {'value': 'only-limit', 'stratum': 'boundary', 'features': frozenset({'at_limit'})},
            {'value': 'both', 'stratum': 'interaction',
             'features': frozenset({'at_limit', 'format_char'})},
        ]
        chosen = cover.select_greedy(pool, 1, tie_seed=0)
        self.assertEqual(chosen, ['both'])

    def test_exact_matches_greedy_on_a_tiny_pool(self):
        pool = [
            {'value': 'a', 'stratum': 'boundary', 'features': frozenset({'empty'})},
            {'value': 'b', 'stratum': 'boundary', 'features': frozenset({'at_limit'})},
            {'value': 'c', 'stratum': 'interaction', 'features': frozenset({'at_limit', 'compat'})},
            {'value': 'd', 'stratum': 'interaction', 'features': frozenset({'over_limit', 'format_char'})},
        ]
        exact = cover.select_exact(pool, 2)
        greedy = cover.select_greedy(pool, 2, tie_seed=1)
        self.assertIsNotNone(exact)
        self.assertGreaterEqual(_covered(pool, exact), _covered(pool, greedy))

    def test_boundary_budget_repeats_boundary_probes(self):
        pool = [
            {'value': 'boundary', 'stratum': 'boundary', 'features': frozenset({'empty'})},
            {'value': 'interaction', 'stratum': 'interaction', 'features': frozenset({'at_limit', 'compat'})},
        ]
        chosen = cover.select_boundary(pool, 4)
        self.assertEqual(chosen, ['boundary', 'boundary', 'boundary', 'boundary'])

    def test_exact_abstains_when_the_search_is_large(self):
        pool = [{'value': index, 'stratum': 'random', 'features': frozenset({cover.FEATURES[index % 4]})}
                for index in range(20)]
        self.assertIsNone(cover.select_exact(pool, 8))


def _covered(pool, values):
    by_value = {item['value']: item['features'] for item in pool}
    covered = set()
    for value in values:
        covered |= cover.obligation_ids(by_value[value])
    return len(covered)


if __name__ == '__main__':
    unittest.main()
