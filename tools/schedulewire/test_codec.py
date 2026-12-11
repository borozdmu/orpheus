import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
import unittest

from tools.schedulewire.codec import Expectations, Unattested, correlate, decode

CASES = json.loads((Path(__file__).parents[2] / 'testdata/schedule-wire/golden.json').read_text())
NOW = datetime(2026, 12, 10, 12, 0, 30, tzinfo=timezone.utc)
EXPECTED = Expectations('11111111-1111-4111-8111-111111111111', bytes.fromhex('a1'*32),
                        '22222222-2222-4222-8222-222222222222', '33333333-3333-4333-8333-333333333333',
                        'b2'*32, NOW)

class WireTest(unittest.TestCase):
    def test_shared_golden(self):
        for case in CASES:
            with self.subTest(case=case['name']):
                raw = case['raw'].encode('utf8')
                if case['accept']:
                    value = decode(raw)
                    self.assertIs(type(value), Unattested)
                    expected = replace(EXPECTED, now=datetime(9999, 12, 31, 23, 59, 58, tzinfo=timezone.utc)) if case['name'] == 'year-9999' else EXPECTED
                    self.assertIsNone(correlate(value, expected))
                    if case['name'] == 'private-group':
                        self.assertEqual(value.kind, 'private_group')
                        self.assertNotEqual(value.delivery.audience.channel_id, value.policy.audience.channel_id)
                else:
                    with self.assertRaisesRegex(ValueError, '^invalid schedule snapshot$'):
                        decode(raw)

    def test_correlation_is_not_authentication(self):
        value = decode(CASES[0]['raw'].encode())
        bad = Expectations(EXPECTED.request_id, b'x'*32, EXPECTED.invocation_id,
                           EXPECTED.credential_id, EXPECTED.assignment_digest, NOW)
        with self.assertRaises(ValueError):
            correlate(value, bad)
        expired = Expectations(EXPECTED.request_id, EXPECTED.challenge, EXPECTED.invocation_id,
                               EXPECTED.credential_id, EXPECTED.assignment_digest,
                               datetime(2026, 12, 10, 12, 1, 1, tzinfo=timezone.utc))
        with self.assertRaises(ValueError):
            correlate(value, expired)
        # Repeated correlation succeeds: this codec has no replay store.
        self.assertIsNone(correlate(value, EXPECTED))
        self.assertIsNone(correlate(value, EXPECTED))

    def test_invalid_unicode_and_byte_bound(self):
        with self.assertRaises(ValueError):
            decode(b'\xff')
        with self.assertRaises(ValueError):
            decode(b'{' + b' ' * (1 << 20) + b'}')
        raw = CASES[0]['raw'].replace('synthetic', r'\ud800').encode()
        with self.assertRaises(ValueError):
            decode(raw)

if __name__ == '__main__':
    unittest.main()
