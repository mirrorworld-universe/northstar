"""One devnet-only sponsor transfer for the off-host 62-request settlement retest."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import time

from continuity_devnet import Rpc, public_bytes, public_text
from continuity_rollout_state import DEVNET, canonical, immutable_json, require
from retained_signer_start import hold_locks, installation, native_binding, verified_ready
import vrf_telemetry as telemetry

NATIVE = 'ab7b6746e26e2d5425eb4a5a9f6b3c91c00fbd22'
PLAN_SHA = '55ec1603870746768cd39d779cdf99e0fce7fcd78e6df5e9852501a9c080063f'
PAYER = '7z38ScuKfVpPEVM65boJrD3yhSDjZRX2fTbdXfU9mP3Y'
RECIPIENT = '4btNi3DtQWL5fUL2e6eaVodQi4nnnjq4q5Gn4sAFVeKk'
PAYER_KEY = Path('/etc/northstar-vrf-isolated/keys/admin.json')
RECORD = Path('/solana/northstar/vrf-isolated/public-vrf-retest-ab7b-funding')
AMOUNT = 60_000_000
FEE = 5_000
FINAL = {'commitment': 'finalized'}


def transfer_message(blockhash):
    return (bytes([1, 0, 1, 3]) + public_bytes(PAYER) + public_bytes(RECIPIENT) + bytes(32)
            + public_bytes(blockhash) + bytes([1, 2, 2, 0, 1, 12]) + struct.pack('<IQ', 2, AMOUNT))


def open_sponsor(path=PAYER_KEY):
    require(path.parent.lstat().st_uid == 0 and stat.S_IMODE(path.parent.lstat().st_mode) == 0o700,
            'benchmark sponsor credential directory differs')
    value = json.loads(telemetry.read_bounded(path, 1024, 0))
    require(isinstance(value, list) and len(value) == 64 and all(type(b) is int and 0 <= b < 256 for b in value),
            'benchmark sponsor credential format differs')
    key = bytes(value)
    require(key[32:] == public_bytes(PAYER), 'benchmark sponsor credential identity differs')
    return bytes.fromhex('302e020100300506032b657004220420') + key[:32]


def sponsor_signature(message):
    private = open_sponsor()

    def openssl(arguments, descriptors=()):
        reply = subprocess.run(['/usr/bin/openssl', *arguments], input=private, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, check=True, timeout=5, pass_fds=descriptors)
        return reply.stdout

    public = openssl(['pkey', '-inform', 'DER', '-pubout', '-outform', 'DER'])
    require(public == bytes.fromhex('302a300506032b6570032100') + public_bytes(PAYER), 'benchmark sponsor seed differs')
    with tempfile.TemporaryFile() as data:
        data.write(message)
        data.flush()
        signature = openssl(['pkeyutl', '-sign', '-rawin', '-keyform', 'DER', '-inkey', '/dev/stdin',
                             '-in', f'/proc/self/fd/{data.fileno()}'], (data.fileno(),))
    require(len(signature) == 64, 'invalid sponsor signature width')
    return signature


def preview(l1, er, owner):
    require(not os.path.lexists(RECORD), 'the one permitted sponsor transfer already has a durable record')
    binding, profile, native_owner, _ = native_binding(NATIVE, PLAN_SHA, owner)
    selected = installation(profile, binding, owner)
    signer = verified_ready(profile, selected)
    require(telemetry.relay_status(binding, native_owner)['phase'] == 'running', 'retained VRF relay is not running')
    require(l1.call('getGenesisHash') == DEVNET and er.call('getGenesisHash') == '1' * 32
            and er.call('getSessionPda') == binding['session'], 'wrong retained devnet endpoints')
    require(l1.account(RECIPIENT) is None and er.account(RECIPIENT) is None, 'disposable recipient is not unused on both layers')
    source = l1.account(PAYER)
    require(source is not None and not source['executable'] and source['owner'] == '1' * 32 and not source['raw'],
            'benchmark sponsor must be the same System account')
    require(source['lamports'] >= AMOUNT + FEE,
            f'Solana devnet sponsor {PAYER} is short {AMOUNT + FEE - source["lamports"]} lamports; no faucet')
    return {'version': 1, 'kind': 'off-host-62-request-devnet-benchmark-sponsor',
            'native_revision': NATIVE, 'native_plan_sha256': PLAN_SHA, 'session': binding['session'], 'context': binding['context'],
            'validator_pid': binding['validator_pid'], 'validator_invocation': binding['invocation_id'], 'signer': signer,
            'network_genesis': DEVNET, 'payer': PAYER, 'recipient': RECIPIENT, 'amount_lamports': AMOUNT,
            'fee_lamports': FEE, 'source_balance_lamports': source['lamports'], 'maximum_debit_lamports': AMOUNT + FEE,
            'coordinator': binding['coordinator'], 'consumer': binding['consumer'], 'verifier': binding['verifier'],
            'vrf_public_key': binding['vrf_public_key'], 'fulfiller': binding['fulfiller']}


def fund(l1, review, report):
    require(not os.path.lexists(RECORD), 'the one permitted sponsor transfer already has a durable record')
    recent = l1.call('getLatestBlockhash', [{'commitment': 'confirmed'}])
    blockhash = recent['value']['blockhash']
    message = transfer_message(blockhash)
    value = l1.call('getFeeForMessage', [base64.b64encode(message).decode(), {'commitment': 'confirmed'}])['value']
    require(value == FEE, 'sponsor transaction fee differs')
    unsigned = base64.b64encode(b'\x01' + bytes(64) + message).decode()
    simulation = l1.call('simulateTransaction', [unsigned, {'encoding': 'base64', 'commitment': 'confirmed',
        'sigVerify': False, 'replaceRecentBlockhash': False, 'accounts': {'encoding': 'base64', 'addresses': [PAYER, RECIPIENT]}}])['value']
    require(simulation['err'] is None and simulation['accounts'][1]['lamports'] == AMOUNT
            and simulation['accounts'][0]['lamports'] == review['source_balance_lamports'] - AMOUNT - FEE,
            'sponsor simulation did not match the reviewed amount and fee')
    signature = sponsor_signature(message)
    identifier = public_text(signature)
    wire = base64.b64encode(b'\x01' + signature + message).decode()
    RECORD.mkdir(mode=0o700)
    immutable_json(RECORD / 'original.json', {'review': review, 'review_sha256': report['review_sha256'],
                                                'signature': identifier, 'wire_base64': wire})
    report.update(signature=identifier, send_offers=1)
    try:
        accepted = l1.call('sendTransaction', [wire, {'encoding': 'base64', 'preflightCommitment': 'confirmed', 'maxRetries': 0}])
        require(accepted == identifier, 'RPC acknowledgement does not match the sole signed original')
    except (OSError, ValueError):
        pass
    deadline = time.monotonic() + 80
    while time.monotonic() < deadline:
        confirmation = l1.call('getTransaction', [identifier, FINAL | {'encoding': 'base64', 'maxSupportedTransactionVersion': 0}])
        if confirmation is not None:
            break
        time.sleep(1)
    else:
        raise ValueError('sponsor original did not finalize; do not retry')
    meta = confirmation['meta']
    require(confirmation['transaction'] == [wire, 'base64'] and meta['err'] is None and meta['fee'] == FEE
            and meta['preBalances'][0] - meta['postBalances'][0] == AMOUNT + FEE and meta['preBalances'][1] == 0
            and meta['postBalances'][1] == AMOUNT, 'finalized sponsor transaction or debit differs')
    report.update(result='funded', transactions=1, finalized_l1_slot=confirmation['slot'], debit_lamports=AMOUNT + FEE)
    immutable_json(RECORD / 'receipt.json', report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--review-sha256', default='')
    args = parser.parse_args()
    report = {'result': 'not_admitted', 'send_offers': 0, 'transactions': 0}
    exit_code = 0
    try:
        require(os.geteuid() == 0, 'fixed retained devnet runner required')
        owner = telemetry.STATE.lstat().st_uid
        require(owner > 0, 'invalid retained control owner')
        telemetry.directory(RECORD.parent, owner)
        l1, er = Rpc('http://127.0.0.1:8899'), Rpc('http://127.0.0.1:8910')
        with hold_locks(owner, bool(args.review_sha256)):
            review = preview(l1, er, owner)
            digest = hashlib.sha256(canonical(review)).hexdigest()
            report.update(result='preview', review=review, review_sha256=digest)
            if args.review_sha256:
                require(args.review_sha256 == digest, 'funding review changed; no send')
                fund(l1, review, report)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        report.update(result='halted', error=str(error) if type(error) is ValueError else type(error).__name__)
        exit_code = 1
    print(json.dumps(report, sort_keys=True))
    return exit_code


if __name__ == '__main__':
    raise SystemExit(main())
