import subprocess
import unittest
from unittest.mock import patch

import retained_signer_start as start


class SignerStartTest(unittest.TestCase):
    def setUp(self):
        command = ' '.join(start.handoff.signer_command(start.ER_RPC))
        self.state = {'ActiveState': 'inactive', 'SubState': 'dead', 'MainPID': '0', 'Result': 'success',
                      'ExecMainStartTimestampMonotonic': '0', 'UnitFileState': 'disabled', 'LoadState': 'loaded',
                      'DynamicUser': 'yes', 'Restart': 'no', 'NRestarts': '0', 'NoNewPrivileges': 'yes',
                      'NeedDaemonReload': 'no', 'FragmentPath': str(start.handoff.SIGNER_UNIT), 'DropInPaths': '',
                      'ExecStart': '{ argv[]=' + command + ' ; }'}
        self.profile = {'confirmed_signer': {'source_revision': 'a' * 40}}
        self.native = {'MainPID': '45', 'InvocationID': '2' * 32}
        self.signer = {'pid': 46, 'invocation_id': '3' * 32, 'mode': 'trusted_er_confirmed'}
        self.binding = {'session': 'session', 'context': 'c' * 64}
        self.mock(start, 'systemd_signer', side_effect=lambda: '\n'.join('='.join(item) for item in self.state.items()))
        self.evidence = self.mock(start, 'startup_evidence', return_value={'observed': True, 'empty': True})
        self.mock(start, 'native_binding', return_value=(self.binding, self.profile, 1000, self.native))
        self.mock(start, 'installation', return_value=self.profile['confirmed_signer'])
        self.admissions = self.mock(start, 'journal', return_value=((1, 25), 'f' * 64))
        self.mock(start.telemetry, 'properties', return_value=self.native)
        self.start = self.mock(start.subprocess, 'run')
        self.ready = self.mock(start, 'wait_ready', return_value=self.signer)
        self.active = self.mock(start, 'verified_ready', return_value=self.signer)

    def mock(self, module, name, **options):
        patcher = patch.object(module, name, **options)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def run_controller(self, digest=''):
        report = {'signer_start_offers': 0}
        start.inspect_or_start('d' * 40, 'b' * 64, digest, 1000, report)
        return report

    def test_only_exact_clean_stop_review_permits_one_signer_start(self):
        inspection = self.run_controller()
        self.assertEqual(inspection['status'], 'reviewable_stopped_signer')
        self.start.assert_not_called()
        result = self.run_controller(inspection['signer_start_sha256'])
        self.assertEqual(result['status'], 'started_and_authenticated')
        self.assertEqual(result['signer_start_offers'], 1)
        self.assertTrue(result['admissions_bytes_unchanged'])
        self.start.assert_called_once_with(
            ['systemctl', '--no-ask-password', '--job-mode=fail', 'start', start.handoff.SIGNER],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=30)
        self.ready.assert_called_once()

    def test_new_stop_cannot_reuse_previous_review(self):
        digest = self.run_controller()['signer_start_sha256']
        self.state['ExecMainStartTimestampMonotonic'] = '24'
        with self.assertRaisesRegex(ValueError, 'reviewed stopped signer state changed'):
            self.run_controller(digest)
        self.start.assert_not_called()

    def test_active_signer_is_not_restarted(self):
        self.state.update(ActiveState='active', SubState='running', MainPID='46')
        self.assertEqual(self.run_controller('f' * 64)['status'], 'already_ready')
        self.active.assert_called_once()
        self.start.assert_not_called()

    def test_enabled_signer_exit_one_requires_a_new_exact_start_review(self):
        clean_digest = self.run_controller()['signer_start_sha256']
        self.state.update(ActiveState='failed', SubState='failed', Result='exit-code', ExecMainCode='1',
                          ExecMainStatus='1', ExecMainExitTimestampMonotonic='6500', UnitFileState='enabled')
        failed = self.run_controller()
        self.assertEqual(failed['status'], 'reviewable_failed_signer')
        self.start.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'stopped signer state changed'):
            self.run_controller(clean_digest)
        self.assertEqual(self.run_controller(failed['signer_start_sha256'])['status'], 'started_and_authenticated')
        self.start.assert_called_once()

    def test_a_known_startup_failure_is_not_retried(self):
        self.state.update(ActiveState='failed', SubState='failed', Result='exit-code', ExecMainCode='1',
                          ExecMainStatus='1', ExecMainExitTimestampMonotonic='6500', UnitFileState='enabled')
        digest = self.run_controller()['signer_start_sha256']
        self.evidence.return_value = {'observed': True, 'markers': ['permission_denied']}
        self.assertEqual(self.run_controller()['status'], 'stopped_not_startable')
        with self.assertRaisesRegex(ValueError, 'signer stop evidence'):
            self.run_controller(digest)
        self.start.assert_not_called()

    def test_other_failures_and_changed_unit_are_not_started(self):
        digest = self.run_controller()['signer_start_sha256']
        self.state.update(ActiveState='failed', SubState='failed', Result='exit-code', ExecMainCode='1',
                          ExecMainStatus='203', ExecMainExitTimestampMonotonic='6500', UnitFileState='enabled')
        self.assertEqual(self.run_controller()['status'], 'stopped_not_startable')
        with self.assertRaisesRegex(ValueError, 'signer stop evidence'):
            self.run_controller(digest)
        self.state.update(ActiveState='inactive', SubState='dead', Result='success', DropInPaths='/changed.conf')
        with self.assertRaisesRegex(ValueError, 'drop-ins differ'):
            self.run_controller(digest)
        self.start.assert_not_called()

    def test_uncertain_start_never_offers_a_second_start(self):
        digest = self.run_controller()['signer_start_sha256']
        self.start.side_effect = subprocess.TimeoutExpired('systemctl', 30)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_controller(digest)
        self.start.assert_called_once()
        self.ready.assert_not_called()

    def test_journal_changes_invalidate_start_review(self):
        digest = self.run_controller()['signer_start_sha256']
        self.admissions.return_value = ((1, 25), 'a' * 64)
        with self.assertRaisesRegex(ValueError, 'reviewed stopped signer state changed'):
            self.run_controller(digest)
        self.start.assert_not_called()


if __name__ == '__main__':
    unittest.main()
