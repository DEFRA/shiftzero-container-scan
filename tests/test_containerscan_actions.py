import unittest

from containerscan_actions import (
    NO_FIX_ACTION,
    SCANNER_AGREED_FIX_ACTION,
    has_no_known_fix,
    remediation_action,
    scanner_agreed_fix,
)

OUTSIDE = 'Package outside Debian review scope'
AGREED = {
    'Vendor Status': OUTSIDE,
    'Fix Available': 'Yes',
    'Fixed Versions': '1.2.5-r4',
    'Grype Fixed Versions': '1.2.5-r4',
    'Trivy Fixed Versions': ' 1.2.5-r4 ',
}


class ScannerAgreedFixTests(unittest.TestCase):
    def test_both_scanners_reporting_one_identical_version_is_agreed(self):
        self.assertEqual(scanner_agreed_fix(AGREED), '1.2.5-r4')
        self.assertEqual(remediation_action(AGREED), SCANNER_AGREED_FIX_ACTION)

    def test_disagreement_missing_evidence_or_vendor_review_is_not_agreed(self):
        cases = {
            'different versions': {'Trivy Fixed Versions': '1.2.5-r5'},
            'several versions': {'Grype Fixed Versions': '1.3, 1.4'},
            'one scanner only': {'Trivy Fixed Versions': ''},
            'fix availability conflict': {'Fix Available': 'Conflicting'},
            'debian package': {'Vendor Status': 'No Debian fix confirmed'},
            'vendor review disabled': {'Vendor Status': 'Review disabled'},
            'no vendor status': {'Vendor Status': ''},
        }
        for name, override in cases.items():
            with self.subTest(name):
                row = {**AGREED, **override}
                self.assertEqual(scanner_agreed_fix(row), '')
                self.assertNotEqual(remediation_action(row), SCANNER_AGREED_FIX_ACTION)

    def test_vendor_confirmed_fix_takes_precedence(self):
        row = {
            **AGREED,
            'Vendor Status': 'Fix available',
            'Vendor Fixed Version': '1.2.5-r4',
            'Vendor Advisory URL': 'https://security.example.org/advisory',
        }
        self.assertEqual(
            remediation_action(row),
            'Apply the vendor-confirmed fix, then rebuild and rescan',
        )


class NoKnownFixTests(unittest.TestCase):
    def test_no_fix_from_vendor_or_either_scanner(self):
        for status in ('No Debian fix confirmed', OUTSIDE):
            with self.subTest(status):
                row = {'Vendor Status': status, 'Fix Available': 'Unknown'}
                self.assertTrue(has_no_known_fix(row))
                self.assertEqual(remediation_action(row), NO_FIX_ACTION)

    def test_any_reported_fix_or_unresolved_evidence_needs_review(self):
        base = {'Vendor Status': 'No Debian fix confirmed', 'Fix Available': 'No'}
        cases = {
            'scanner version': {'Grype Fixed Versions': '1.1'},
            'merged version': {'Fixed Versions': '1.1'},
            'fix available': {'Fix Available': 'Yes'},
            'conflict': {'Fix Available': 'Conflicting'},
            'undetermined': {'Vendor Status': 'Applicability undetermined'},
            'feed unavailable': {'Vendor Status': 'Debian feed unavailable'},
            'no vendor status': {'Vendor Status': ''},
        }
        for name, override in cases.items():
            with self.subTest(name):
                self.assertFalse(has_no_known_fix({**base, **override}))


if __name__ == '__main__':
    unittest.main()
