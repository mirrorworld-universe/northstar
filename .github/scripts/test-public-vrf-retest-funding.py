import base64
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import public_vrf_retest_funding as sponsor


class FundingTest(unittest.TestCase):
    def test_wire_is_one_system_transfer_to_the_disposable_wallet(self):
        blockhash = '1' * 32
        wire = sponsor.transfer_message(blockhash)
        self.assertEqual(wire[:4], bytes([1, 0, 1, 3]))
        self.assertEqual(wire[4:36], sponsor.public_bytes(sponsor.PAYER))
        self.assertEqual(wire[36:68], sponsor.public_bytes(sponsor.RECIPIENT))
        self.assertEqual(wire[68:132], bytes(64))
        self.assertEqual(wire[132:138], bytes([1, 2, 2, 0, 1, 12]))
        self.assertEqual(struct.unpack('<IQ', wire[138:]), (2, 60_000_000))

    def test_ambiguous_acknowledgement_has_no_retry_and_keeps_exact_receipt(self):
        signature = bytes(range(64))
        sig = sponsor.public_text(signature)
        balance = 12_000_000_000
        sent = []

        class Rpc:
            def call(self, method, params):
                if method == 'getLatestBlockhash':
                    return {'value': {'blockhash': '1' * 32}}
                if method == 'getFeeForMessage':
                    return {'value': sponsor.FEE}
                if method == 'simulateTransaction':
                    return {'value': {'err': None, 'accounts': [{'lamports': balance - sponsor.AMOUNT - sponsor.FEE},
                                                                {'lamports': sponsor.AMOUNT}]}}
                if method == 'sendTransaction':
                    sent.append(params)
                    raise TimeoutError('no acknowledgement')
                if method == 'getTransaction' and params[0] == sig:
                    return {'slot': 1, 'transaction': [sent[0][0], 'base64'], 'meta': {
                        'err': None, 'fee': sponsor.FEE, 'preBalances': [balance, 0, 1],
                        'postBalances': [balance - sponsor.AMOUNT - sponsor.FEE, sponsor.AMOUNT, 1]}}
                raise AssertionError(method)

        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'receipt'
            report = {'review_sha256': 'c' * 64}
            review = {'source_balance_lamports': balance}
            with patch.object(sponsor, 'RECORD', path), patch.object(sponsor, 'sponsor_signature', return_value=signature) as sign:
                sponsor.fund(Rpc(), review, report)
                with self.assertRaisesRegex(ValueError, 'already has a durable record'):
                    sponsor.fund(Rpc(), review, report)
            sign.assert_called_once()
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0][1]['maxRetries'], 0)
            self.assertEqual(base64.b64decode(sent[0][0])[:65], b'\x01' + signature)
            self.assertEqual(report['result'], 'funded')
            self.assertEqual(report['transactions'], 1)
            self.assertEqual(json.loads((path / 'original.json').read_text())['signature'], sig)
            self.assertEqual(json.loads((path / 'receipt.json').read_text()), report)


if __name__ == '__main__':
    unittest.main()
