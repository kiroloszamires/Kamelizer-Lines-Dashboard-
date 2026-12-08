import unittest

import alerts


class ParseThresholdsTests(unittest.TestCase):
    def test_parses_valid_thresholds_and_ignores_invalid_values(self):
        self.assertEqual(
            alerts.parse_thresholds("5; 2,5,0,365,366,-1,invalid"),
            [0, 2, 5, 365],
        )


if __name__ == "__main__":
    unittest.main()
