"""Sonic: Inspect or start the already-qualified confirmed signer. No install or validator action."""
import argparse
from contextlib import ExitStack, contextmanager
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
from urllib.error import HTTPError

from continuity_rollout_state import DEVNET, file_hash, require
import vrf_relay_handoff as handoff
import vrf_relay_profile as relay
import vrf_telemetry as telemetry

ER_RPC = 'http://127.0.0.1:8910'
L1_RPC = 'http://127.0.0.1:8899'
ER_GENESIS = '1' * 32
LOCKS = (telemetry.STATE.with_name('continuity-v2-deploy.lock'), relay.PROFILE.parent / 'operator.lock')
LIFECYCLE = ('ActiveState', 'SubState', 'MainPID', 'Result', 'ExecMainCode', 'ExecMainStatus', 'UnitFileState',
             'ExecMainStartTimestampMonotonic', 'ExecMainExitTimestampMonotonic')
SIGNER_FIELDS = (*LIFECYCLE, 'LoadState', 'ExecStart', 'FragmentPath', 'DropInPaths', 'InvocationID', 'LogNamespace',
                 'InactiveEnterTimestampMonotonic', 'NeedDaemonReload', 'DynamicUser', 'Restart', 'NRestarts', 'NoNewPrivileges')
NATIVE_FIELDS = ('MainPID', 'InvocationID', 'ExecStart', 'ActiveState', 'SubState', 'NRestarts')


@contextmanager
def hold_locks(owner, start):
    with ExitStack() as stack:
        for path in LOCKS:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == owner
                    and stat.S_IMODE(info.st_mode) == 0o600, 'retained operation lock differs')
            fcntl.flock(fd, (fcntl.LOCK_EX if start else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        yield


def systemd_signer():
    command = ['systemctl', 'show', '--all', '--property=' + ','.join(SIGNER_FIELDS), handoff.SIGNER]
    code, raw, limited = telemetry.bounded_command(command, 32 * 1024, 5)
    require(code == 0 and limited is None, 'signer systemd state unavailable')
    return raw.decode()


def lifecycle_report(raw):
    values = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
    return {key: values[key] for key in LIFECYCLE if re.fullmatch('[a-zA-Z0-9_-]{1,48}', values.get(key, ''))}


def startup_evidence(service):
    command = ['journalctl', '--boot', '--unit', handoff.SIGNER, '--no-pager', '--lines=32', '--output=cat']
    namespace = next((line[13:] for line in service.splitlines() if line.startswith('LogNamespace=')), '')
    if namespace:
        require(re.fullmatch('[a-zA-Z0-9_.-]{1,64}', namespace), 'signer journal namespace differs')
        command.append('--namespace=' + namespace)
    code, raw, limited = telemetry.bounded_command(command, 64 * 1024, 5)
    if code != 0 or limited is not None:
        return {'observed': False}
    text = raw.lower()
    return {'observed': True, 'empty': not raw.strip(), 'markers': [label for marker, label in (
        (b'deactivated successfully', 'clean_stop'), (b'failed at step', 'systemd_start_failure'),
        (b'request signer configuration rejected', 'configuration_rejected'),
        (b'request signer admission failed', 'admission_rejected'), (b'permission denied', 'permission_denied'),
        (b'address already in use', 'listener_in_use'), (b'worker thread', 'worker_thread_error'),
        (b'connection refused', 'dependency_connection_refused'),
    ) if marker in text]}


def native_binding(revision, plan_sha, owner):
    values = telemetry.properties()
    binding, native_owner, profile = telemetry.qualified_plan_binding(revision, plan_sha, values, full_hash=True)
    require(telemetry.STATE.lstat().st_uid == owner, 'Native control owner changed')
    relay.validate(profile, binding, ER_GENESIS, L1_RPC, ER_RPC)
    require(relay.confirmed(profile), 'only an already-qualified confirmed-ER signer can be started')
    require(telemetry.rpc(8899, 'getGenesisHash').get('value') == DEVNET
            and telemetry.rpc(8910, 'getGenesisHash').get('value') == ER_GENESIS
            and telemetry.rpc(8910, 'getSessionPda').get('value') == binding['session']
            and telemetry.rpc(8910, 'getHealth').get('value') == 'ok', 'retained devnet RPC identity or health differs')
    binary = telemetry.STATE / 'upgrades' / revision / 'runtime/bin/agave-validator'
    require(os.path.samestat((handoff.PROC / str(binding['validator_pid']) / 'exe').stat(), binary.lstat()),
            'running Native executable differs')
    return binding, profile, native_owner, {key: values[key] for key in NATIVE_FIELDS}


def installation(profile, binding, owner):
    receipt_sha = profile['retained_upgrade_receipt_sha256']
    telemetry.directory(handoff.ROOT, owner, private=True)
    receipt = json.loads(telemetry.read_bounded(handoff.ROOT / (receipt_sha + '.json'), 1024 * 1024, owner))
    handoff.validate_receipt(receipt)
    require(handoff.checksum(receipt) == receipt_sha
            and all(receipt['identity'][key] == binding[key] for key in ('session', 'context'))
            and receipt['new_configuration_sha256'] == relay.configuration_hash(relay.settled_projection(profile)),
            'retained signer receipt or configuration binding differs')
    selected = profile['confirmed_signer']
    binary = handoff.SIGNER_CURRENT.parent / selected['source_revision'] / 'vrf-request-signer'
    current = handoff.SIGNER_CURRENT.lstat()
    require(stat.S_ISLNK(current.st_mode) and current.st_uid == 0 and handoff.SIGNER_CURRENT.resolve() == binary.parent,
            'retained signer executable link differs')
    for path, digest in ((binary, selected['binary_sha256']), (handoff.SIGNER_CONFIG, receipt['signer']['configuration_sha256']),
                         (handoff.SIGNER_UNIT, selected['unit_sha256'])):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0
                and not info.st_mode & 0o022 and file_hash(path) == digest, 'retained signer artifact differs')
    return selected


def journal(native_owner):
    path = handoff.ADMISSIONS
    owner = path.lstat().st_uid
    require(owner > 0 and owner != native_owner, 'signer admissions owner differs')
    telemetry.directory(path.parent, owner, private=True)
    marker = path.with_name('writer.lock').lstat()
    require(stat.S_ISREG(marker.st_mode) and marker.st_nlink == 1 and marker.st_uid == owner
            and stat.S_IMODE(marker.st_mode) == 0o600, 'retained admissions writer marker differs')
    raw = telemetry.read_bounded(path, 16 * 1024 * 1024, owner)
    require(raw, 'retained admissions journal is empty')
    return (marker.st_dev, marker.st_ino), sha256(raw).hexdigest()


def verified_ready(profile, selected):
    report = handoff.confirmed_signer_runtime(selected['source_revision'])
    require(report['binary_sha256'] == selected['binary_sha256'], 'running signer bytes differ')
    relay.verify_signer_info(report['info'], profile['configuration']['worker']['vrf_public_key'], *relay.expected_signer(profile))
    return {'pid': report['pid'], 'invocation_id': report['invocation_id'], 'mode': report['info']['commitment']}


def wait_ready(profile, selected):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        state = lifecycle_report(systemd_signer()).get('ActiveState')
        require(state in ('active', 'activating'), 'signer exited before authenticated readiness')
        if state == 'active':
            try:
                return verified_ready(profile, selected)
            except HTTPError:
                raise ValueError('retained signer readiness rejected authenticated read') from None
            except OSError:
                pass
        time.sleep(0.5)
    raise ValueError('retained signer authenticated readiness timed out')


def reviewable_stop(state, evidence):
    if state.get('MainPID') != '0':
        return None
    if (state.get('ActiveState'), state.get('SubState'), state.get('Result')) == ('inactive', 'dead', 'success'):
        return 'reviewable_stopped_signer'
    flags = set(evidence.get('markers', []))
    if (all(state.get(key) == value for key, value in {
            'ActiveState': 'failed', 'SubState': 'failed', 'Result': 'exit-code',
            'ExecMainCode': '1', 'ExecMainStatus': '1', 'UnitFileState': 'enabled',
        }.items()) and re.fullmatch('[1-9][0-9]{0,19}', state.get('ExecMainExitTimestampMonotonic', ''))
            and not flags.intersection({'configuration_rejected', 'systemd_start_failure', 'permission_denied',
                                        'listener_in_use', 'worker_thread_error'})):
        return 'reviewable_failed_signer'
    return None


def inspect_or_start(revision, plan_sha, start_sha, owner, report):
    raw = systemd_signer()
    report['before'] = lifecycle_report(raw)
    report['startup_evidence'] = startup_evidence(raw)
    binding, profile, native_owner, native = native_binding(revision, plan_sha, owner)
    report.update(native_revision=revision, native_plan_sha256=plan_sha, session=binding['session'], context=binding['context'])
    selected = installation(profile, binding, owner)
    writer, admissions_sha = journal(native_owner)
    state = handoff.signer_service_spec(raw, handoff.signer_command(ER_RPC))
    require(all(state.get(key) == value for key, value in {
        'LoadState': 'loaded', 'DynamicUser': 'yes', 'Restart': 'no', 'NRestarts': '0',
        'NoNewPrivileges': 'yes', 'NeedDaemonReload': 'no',
    }.items()) and state.get('UnitFileState') in ('enabled', 'disabled'), 'retained signer effective start policy differs')
    if state['ActiveState'] == 'active':
        report.update(status='already_ready', signer=verified_ready(profile, selected))
        return
    status = reviewable_stop(state, report['startup_evidence'])
    if status is None:
        require(not start_sha, 'signer stop evidence requires separate reconciliation')
        report['status'] = 'stopped_not_startable'
        return
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    review = handoff.checksum({'version': 1, 'boot': boot, 'state': state, 'native': binding,
                              'journal_writer': writer, 'admissions_sha256': admissions_sha,
                              'startup_evidence': report['startup_evidence']})
    report.update(status=status, signer_start_sha256=review)
    if not start_sha:
        return
    require(start_sha == review, 'reviewed stopped signer state changed')
    before_start = telemetry.properties()
    require(systemd_signer() == raw and journal(native_owner) == (writer, admissions_sha)
            and all(before_start[key] == value for key, value in native.items()),
            'retained state changed before signer start')
    report['signer_start_offers'] = 1
    subprocess.run(['systemctl', '--no-ask-password', '--job-mode=fail', 'start', handoff.SIGNER],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=30)
    ready = wait_ready(profile, selected)
    after = telemetry.properties()
    require(all(after[key] == value for key, value in native.items()), 'Native invocation changed during signer start')
    require(installation(profile, binding, owner) == selected, 'retained signer installation changed during start')
    after_writer, after_sha = journal(native_owner)
    require(after_writer == writer, 'retained admissions writer marker changed')
    report.update(status='started_and_authenticated', signer=ready, admissions_bytes_unchanged=after_sha == admissions_sha)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-revision', required=True)
    parser.add_argument('--native-plan-sha256', required=True)
    parser.add_argument('--start-sha256', default='')
    args = parser.parse_args()
    report = {'version': 1, 'status': 'unavailable', 'signer_start_offers': 0, 'native_service_actions': 0,
              'controller_onchain_transactions': 0, 'callback_qualified': False}
    result = 0
    try:
        require(os.geteuid() == 0 and handoff.revision(args.native_revision) and handoff.sha(args.native_plan_sha256)
                and (not args.start_sha256 or handoff.sha(args.start_sha256)), 'root and exact retained Native digests required')
        owner = telemetry.STATE.lstat().st_uid
        require(owner > 0, 'retained Native control owner differs')
        with hold_locks(owner, bool(args.start_sha256)):
            inspect_or_start(args.native_revision, args.native_plan_sha256, args.start_sha256, owner, report)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        report.update(status='stopped_on_guard', error=str(error) if type(error) is ValueError else type(error).__name__)
        if report['signer_start_offers']:
            try:
                raw = systemd_signer()
                report.update(after=lifecycle_report(raw), startup_evidence=startup_evidence(raw))
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
        result = 1
    print(json.dumps(report, sort_keys=True))
    return result


if __name__ == '__main__':
    raise SystemExit(main())
