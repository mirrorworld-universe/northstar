import tempfile
import unittest
from pathlib import Path
import hashlib
import json
import vrf_relay_profile as relay
import copy
from types import SimpleNamespace
from unittest.mock import patch
from continuity_devnet import public_text
from continuity_rollout_state import service_dropin


class RelayProfileTests(unittest.TestCase):
    def fixture(self):
        keys=[public_text(bytes([value])*32) for value in range(1,7)]
        identity={"session":keys[0],"context":"11"*32}
        profile={"version":1,"context":identity["context"],"configuration":{"version":1,"worker":{
            "network":"devnet_er","rpc_url":"http://127.0.0.1:8910","l1_rpc_url":"http://127.0.0.1:8899",
            "expected_genesis":"11111111111111111111111111111111","er_session":identity["session"],"er_session_context":identity["context"],
            "coordinator":keys[1],"verifier":keys[2],"vrf_public_key":keys[3],"fulfiller":keys[4],
            "coordinator_programdata_sha256":"22"*32,"verifier_programdata_sha256":"33"*32,
            "signer_file":relay.CREDENTIALS+"vrf-relay-fulfiller","state_dir":str(relay.JOURNAL),
            "commitment":"confirmed","allowed_consumers":[keys[5]],"allow_store":False,"poll_ms":2000,"max_attempts":2,"max_records":128},
            "signer":{"url":"http://127.0.0.1:9030","bearer_token_file":relay.CREDENTIALS+"vrf-relay-bearer","policy_sha256":"44"*32}}}
        return profile,identity

    def validate(self,profile,identity):
        return relay.validate(profile,identity,"11111111111111111111111111111111","http://127.0.0.1:8899","http://127.0.0.1:8910")

    def test_complete_remote_only_profile_is_accepted(self):
        profile,identity=self.fixture()
        self.assertEqual(self.validate(profile,identity),profile["configuration"])

    def test_incomplete_local_key_standalone_and_shared_l1_profiles_are_rejected(self):
        profile,identity=self.fixture()
        for changes in ({"vrf_key_file":"/secret"},{"network":"devnet_l1"},{"coordinator":"9XHn4tU6H6gibio4omC9Xs2ZCXyqrhTzY3FRidsHuGgm"},
                        {"er_session_context":"55"*32},{"allow_store":True},{"allowed_consumers":[]},{"rpc_url":"https://leader.example"},
                        {"signer_file":"/etc/northstar-vrf-request-signer/vrf.json"},
                        {"signer_file":"/run/credentials/northstar-validator.service/vrf-relay-fulfiller"}):
            altered=copy.deepcopy(profile); altered["configuration"]["worker"].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):self.validate(altered,identity)
        del profile["configuration"]["worker"]["coordinator"]
        with self.assertRaises(ValueError):self.validate(profile,identity)

    def test_retained_code_handoff_preserves_the_original_binding(self):
        previous,identity=self.fixture()
        profile=copy.deepcopy(previous)
        profile['configuration']['worker']['coordinator_programdata_sha256']='55'*32
        profile['configuration']['signer'].update(policy_sha256='66'*32,retained_policy={
            'policy_sha256':previous['configuration']['signer']['policy_sha256'],
            'coordinator_programdata_sha256':previous['configuration']['worker']['coordinator_programdata_sha256']})
        profile['retained_upgrade_receipt_sha256']='77'*32
        self.assertEqual(self.validate(profile,identity),profile['configuration'])
        self.assertFalse(relay.retained_transition(previous,profile))
        self.assertTrue(relay.retained_transition(profile,profile))
        with self.assertRaises(ValueError):relay.retained_transition(None,profile)
        for changes in ({'max_attempts':1},{'max_records':127},{'allow_store':True}):
            changed=copy.deepcopy(profile);changed['configuration']['worker'].update(changes)
            with self.subTest(changes=changes),self.assertRaises(ValueError):relay.retained_transition(previous,changed)
        changed=copy.deepcopy(profile);changed['configuration']['signer']['retained_policy']['policy_sha256']='88'*32
        with self.assertRaises(ValueError):relay.retained_transition(previous,changed)
        changed=copy.deepcopy(profile);del changed['retained_upgrade_receipt_sha256']
        with self.assertRaises(ValueError):self.validate(changed,identity)

    def test_second_retained_handoff_preserves_origin_and_exact_prior_receipt_policies(self):
        original,identity=self.fixture();previous=copy.deepcopy(original)
        previous['configuration']['worker']['coordinator_programdata_sha256']='55'*32
        previous['configuration']['signer'].update(policy_sha256='66'*32,retained_policy={
            'policy_sha256':original['configuration']['signer']['policy_sha256'],
            'coordinator_programdata_sha256':original['configuration']['worker']['coordinator_programdata_sha256']})
        previous['retained_upgrade_receipt_sha256']='77'*32
        current=copy.deepcopy(previous)
        current['configuration']['worker']['coordinator_programdata_sha256']='88'*32
        current['configuration']['signer'].update(policy_sha256='99'*32,historical_policy_sha256=['66'*32])
        current['retained_upgrade_receipt_sha256']='aa'*32
        self.assertFalse(relay.retained_transition(previous,current))
        self.assertEqual(self.validate(current,identity),current['configuration'])
        self.assertEqual(current['configuration']['signer']['retained_policy'],previous['configuration']['signer']['retained_policy'])
        for history in ([],['bb'*32],['66'*32,'66'*32],['44'*32],['99'*32]):
            changed=copy.deepcopy(current);changed['configuration']['signer']['historical_policy_sha256']=history
            with self.subTest(history=history),self.assertRaises(ValueError):relay.retained_transition(previous,changed)
        changed=copy.deepcopy(current);changed['configuration']['worker']['max_records']=127
        with self.assertRaises(ValueError):relay.retained_transition(previous,changed)
        for history in ([],['00'*32],['gg'*32],['66'*32,'66'*32],['44'*32],['99'*32],[f'{index:064x}' for index in range(1,18)]):
            changed=copy.deepcopy(current);changed['configuration']['signer']['historical_policy_sha256']=history
            with self.subTest(history=history),self.assertRaises(ValueError):self.validate(changed,identity)

    def test_active_profile_changes_require_an_explicit_retained_handoff(self):
        previous,identity=self.fixture();changed=copy.deepcopy(previous)
        changed['configuration']['worker']['coordinator_programdata_sha256']='55'*32
        changed['configuration']['signer']['policy_sha256']='66'*32
        with self.assertRaises(ValueError):relay.retained_transition(previous,changed)

    def test_callback_or_fulfiller_alias_is_rejected(self):
        profile,identity=self.fixture()
        worker=profile["configuration"]["worker"]
        worker["fulfiller"]=worker["vrf_public_key"]
        with self.assertRaises(ValueError):self.validate(profile,identity)

    def test_managed_argument_replacement_is_exact_and_retains_unrelated_flags(self):
        old=["/old", "--portal", "portal", "--account-index", "program-id"]
        self.assertEqual(relay.arguments(old,"/new.json"),old+["--vrf-relay-config","/new.json"])
        configured=relay.arguments(old,"/old.json")
        self.assertEqual(relay.arguments(configured,"/new.json","/old.json"),old+["--vrf-relay-config","/new.json"])
        with self.assertRaises(ValueError): relay.arguments(configured,"/new.json")
        with self.assertRaises(ValueError): relay.arguments(configured+["--vrf-relay-config=/old.json"],"/new.json","/old.json")

    def test_remote_module_dropin_binds_only_delivery_credentials_and_hardening(self):
        text=service_dropin(["/validator","--portal","portal","--vrf-relay-config","/runtime/vrf.json"],"/state/checkpoints","/state/journal")
        self.assertIn("NoNewPrivileges=yes",text)
        self.assertIn("LoadCredential=vrf-relay-fulfiller:",text)
        self.assertIn("LoadCredential=vrf-relay-bearer:",text)
        self.assertIn("RuntimeDirectory=northstar-vrf-relay",text)
        self.assertIn("RuntimeDirectoryMode=0700",text)
        self.assertIn("ExecStartPre=/usr/bin/install -m 0400 %d/vrf-relay-fulfiller %t/northstar-vrf-relay/vrf-relay-fulfiller",text)
        self.assertIn("ExecStartPre=/usr/bin/install -m 0400 %d/vrf-relay-bearer %t/northstar-vrf-relay/vrf-relay-bearer",text)
        self.assertIn("-/run/northstar-vrf-request-signer",text)
        self.assertNotIn("LoadCredential=vrf.json",text)
        self.assertNotIn("NoNewPrivileges",service_dropin(["/validator","--portal","portal"],"/state/checkpoints","/state/journal"))

    def installed(self,uid=1000):
        profile,_=self.fixture();runtime=Path('/runtime')
        return SimpleNamespace(plan={'vrf_relay':profile,'before':{'uid':uid}},runtime=runtime,service='native.service',
            inspect=lambda paths:{str(runtime/'vrf-relay.json'):{'sha256':relay.configuration_hash(profile),'mode':0o400,'uid':uid}},
            ops=SimpleNamespace(execute=lambda arguments:'yes'))

    def test_installed_profile_rechecks_signer_readiness_before_start(self):
        with patch.object(relay,'preflight',side_effect=ValueError('signer is no longer ready')),self.assertRaises(ValueError):
            relay.verify(self.installed())

    def test_root_native_identity_cannot_read_the_isolated_signer_key(self):
        with patch.object(relay,'preflight'),self.assertRaises(ValueError):relay.verify(self.installed(uid=0))

    def test_profile_reads_require_exact_digest_and_private_regular_file(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/"profile.json"
            path.write_text(json.dumps({"version":1,"context":"11"*32,"configuration":{}}))
            path.chmod(0o600)
            sha=hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(relay.read_profile(path,sha)["context"],"11"*32)
            with self.assertRaises(ValueError):relay.read_profile(path,"00"*32)
            path.chmod(0o644)
            with self.assertRaises(ValueError):relay.read_profile(path,sha)

    def l1_fixture(self):
        profile,identity=self.fixture()
        worker=profile["configuration"]["worker"]
        del worker["er_session_context"]
        worker.update(network="devnet_l1",rpc_url="http://127.0.0.1:8899",ws_url="ws://127.0.0.1:8900",
            expected_genesis=relay.DEVNET_L1_GENESIS,l1_rpc_url=None,er_session=None,state_dir=str(relay.L1_JOURNAL))
        profile["configuration"]={"version":1,"mode":"l1",**{key:profile["configuration"][key] for key in ("worker","signer")}}
        return profile,identity

    def test_direct_l1_profile_uses_this_hosts_l1_rpc_and_its_own_journal(self):
        profile,identity=self.l1_fixture()
        self.assertEqual(self.validate(profile,identity),profile["configuration"])
        self.assertEqual(relay.mode(profile),"l1")
        self.assertEqual(relay.journal(profile),relay.L1_JOURNAL)
        checkpoint,_=self.fixture()
        self.assertEqual(relay.journal(checkpoint),relay.JOURNAL)
        self.assertNotEqual(relay.L1_JOURNAL,relay.JOURNAL)

    def test_direct_l1_profile_rejects_er_bindings_other_endpoints_and_handoffs(self):
        profile,identity=self.l1_fixture()
        for changes in ({"network":"devnet_er"},{"rpc_url":"http://127.0.0.1:8910"},{"ws_url":"ws://127.0.0.1:8901"},
                        {"ws_url":"ws://203.0.113.1:8900"},{"expected_genesis":"11111111111111111111111111111111"},
                        {"er_session":identity["session"]},{"er_session_context":identity["context"]},{"l1_rpc_url":"http://127.0.0.1:8899"},
                        {"state_dir":str(relay.JOURNAL)},{"commitment":"finalized"},{"vrf_key_file":"/secret"},
                        {"coordinator":"9XHn4tU6H6gibio4omC9Xs2ZCXyqrhTzY3FRidsHuGgm"}):
            altered=copy.deepcopy(profile); altered["configuration"]["worker"].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):self.validate(altered,identity)
        for signer in ({"retained_policy":{"policy_sha256":"55"*32,"coordinator_programdata_sha256":"66"*32}},
                       {"historical_policy_sha256":["55"*32]}):
            altered=copy.deepcopy(profile); altered["configuration"]["signer"].update(signer)
            with self.subTest(signer=signer), self.assertRaises(ValueError):self.validate(altered,identity)
        altered=copy.deepcopy(profile); altered["configuration"]["mode"]="checkpoint"
        with self.assertRaises(ValueError):self.validate(altered,identity)
        altered=copy.deepcopy(profile); altered["configuration"]["mode"]="er"
        with self.assertRaises(ValueError):self.validate(altered,identity)

    def test_checkpoint_relay_may_switch_to_direct_l1_but_not_back_or_in_place(self):
        checkpoint,_=self.fixture(); direct,_=self.l1_fixture()
        self.assertFalse(relay.retained_transition(None,direct))
        self.assertFalse(relay.retained_transition(checkpoint,direct))
        self.assertTrue(relay.retained_transition(direct,direct))
        with self.assertRaises(ValueError):relay.retained_transition(direct,checkpoint)
        changed=copy.deepcopy(direct); changed["configuration"]["signer"]["policy_sha256"]="66"*32
        with self.assertRaises(ValueError):relay.retained_transition(direct,changed)

    def test_signer_readiness_matches_the_profile_mode(self):
        def upgrade(info):
            def execute(arguments):
                if arguments[0]=="systemctl":
                    return "DynamicUser=yes\nActiveState=active\nSubState=running\nMainPID=42\nRestart=no\nNRestarts=0"
                return json.dumps(info)
            return SimpleNamespace(inspect=lambda paths:{str(path):{"mode":0o400,"uid":0} for path in paths},ops=SimpleNamespace(execute=execute))
        for profile,_ in (self.fixture(),self.l1_fixture()):
            worker,signer=profile["configuration"]["worker"],profile["configuration"]["signer"]
            l1=relay.mode(profile)=="l1"
            info={"version":2 if l1 else 1,"public_key":worker["vrf_public_key"],"policy_sha256":signer["policy_sha256"],
                  "commitment":"confirmed_l1_request" if l1 else "finalized_portal_checkpoint_membership","arbitrary_alpha":False}
            relay.preflight(upgrade(info),profile)
            wrong={**info,"commitment":"finalized_portal_checkpoint_membership" if l1 else "confirmed_l1_request"}
            with self.subTest(mode=relay.mode(profile)),self.assertRaises(ValueError):relay.preflight(upgrade(wrong),profile)


if __name__=="__main__": unittest.main()
