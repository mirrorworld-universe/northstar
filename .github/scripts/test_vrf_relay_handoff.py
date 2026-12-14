import copy
import hashlib
import json
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_vrf_relay_profile as profiles
import vrf_relay_handoff as handoff
import vrf_relay_profile as relay
from continuity_devnet import LOADER, public_bytes, public_text
from continuity_rollout_state import DEVNET, atomic_json, service_dropin
from native_upgrade import STATE_KEYS


class HandoffTests(unittest.TestCase):
    def fixture(self):
        previous,identity=profiles.RelayProfileTests().fixture()
        profile=copy.deepcopy(previous)
        data_address=public_text(bytes([12])*32)
        raw=(3).to_bytes(4,'little')+(50).to_bytes(8,'little')+b'\x01'+bytes([11])*32+b'\x7fELFretained'
        after={'programdata':data_address,'deployment_slot':50,'sha256':hashlib.sha256(raw).hexdigest()}
        retained={'policy_sha256':'44'*32,'coordinator_programdata_sha256':'22'*32}
        profile['configuration']['worker']['coordinator_programdata_sha256']=after['sha256']
        profile['configuration']['signer'].update(policy_sha256='66'*32,retained_policy=retained)
        profile['retained_upgrade_receipt_sha256']='77'*32
        identity.update(version=2,genesis=DEVNET,portal=public_text(bytes([7])*32),token_bridge=public_text(bytes([8])*32),
                        validator=public_text(bytes([9])*32),profile='99'*32)
        plan={'programs':{name:identity[name] for name in ('portal','token_bridge')},'validator':identity['validator'],'profile':identity['profile']}
        before={'arguments':['/old/runtime/bin/agave-validator'],'binary_sha256':'aa'*32,'uid':1000,'gid':100,
                'state_environment':{name:'/retained/'+str(index) for index,name in enumerate(STATE_KEYS)}}
        config=bytearray(360);config[:8]=hashlib.sha256(b'account:ProgramConfigAccount').digest()[:8];config[8]=1
        config[253:263]=(24_000).to_bytes(2,'little')*2+(65_535).to_bytes(2,'little')+(400_000).to_bytes(4,'little')
        config_address=public_text(bytes([13])*32)
        source=json.loads((Path(__file__).resolve().parents[2]/'northstar/vrf-relay/source-lock.json').read_text())['revision']
        value={'version':1,'kind':'retained-er-vrf-handoff','result':'passed','source_revision':'3'*40,
            'relay_source_revision':source,'target_native_revision':'2'*40,'base_revision':'1'*40,
            'base_plan_sha256':handoff.checksum(plan),'native_before':before,'identity':identity,'er_genesis':'11111111111111111111111111111111',
            'old_configuration_sha256':relay.configuration_hash(previous),'new_configuration_sha256':relay.configuration_hash(profile),
            'coordinator_before':{'programdata':data_address,'deployment_slot':40,'sha256':'22'*32},'coordinator_after':after,
            'coordinator_elf_sha256':'bb'*32,'coordinator_config':{'address':config_address,'sha256':hashlib.sha256(config).hexdigest(),
                'default_deadline_slots':24_000,'min_deadline_slots':24_000,'max_deadline_slots':65_535,'max_callback_compute':400_000},
            'signer':{'binary_sha256':'cc'*32,'configuration_sha256':'dd'*32,'unit_sha256':'ee'*32,'admissions_sha256':'88'*32,'pid':9},
            'relay_journal_sha256':'ff'*32,'retained_policy':retained,'peak_lamports':5_000_000_000,
            'native_service_actions':0,'funding_transactions':0,'program_submission_passes':1,'signer_starts':1}
        accounts={profile['configuration']['worker']['coordinator']:{'owner':LOADER,'executable':True,'raw':(2).to_bytes(4,'little')+public_bytes(data_address)},
                  data_address:{'owner':LOADER,'executable':False,'raw':raw},
                  config_address:{'owner':profile['configuration']['worker']['coordinator'],'executable':False,'raw':bytes(config)}}
        binary=handoff.SIGNER_CURRENT.parent/value['source_revision']/'vrf-request-signer'
        files={str(binary):{'uid':0,'mode':0o555,'sha256':value['signer']['binary_sha256']},
            str(handoff.SIGNER_CONFIG):{'uid':0,'mode':0o644,'sha256':value['signer']['configuration_sha256']},
            str(handoff.SIGNER_UNIT):{'uid':0,'mode':0o644,'sha256':value['signer']['unit_sha256']},
            str(handoff.ADMISSIONS):{'uid':65000,'mode':0o600,'sha256':value['signer']['admissions_sha256']},
            str(relay.JOURNAL/'public-state.json'):{'uid':1000,'mode':0o600,'sha256':value['relay_journal_sha256']}}
        commands=[]
        def execute(command):
            commands.append(list(map(str,command)))
            if command[0]=='readlink':return str(binary.parent)+'\n'
            if command[0]=='systemctl':return ('MainPID=9\nFragmentPath='+str(handoff.SIGNER_UNIT)+'\nDropInPaths=\nExecStart={ argv[]='
                +str(handoff.SIGNER_CURRENT/'vrf-request-signer')+' --config '+str(handoff.SIGNER_CONFIG)+' ; }\n')
            return ''
        upgrade=SimpleNamespace(base=Path('/contexts')/value['base_revision'],base_plan=plan,recovery_slot=None,program_floor=10,
            args=SimpleNamespace(revision='4'*40),ops=SimpleNamespace(upstream=SimpleNamespace(account=accounts.get),execute=execute),
            inspect=lambda paths:{str(path):files[str(path)] for path in paths})
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        state=Path(temporary.name);control=state/'retained-upgrades'/value['source_revision'];control.mkdir(mode=0o700,parents=True)
        selected=patch.object(handoff,'ROOT',state/'upgrade-receipts');selected.start();self.addCleanup(selected.stop)
        review={'version':1,'kind':'retained-er-vrf-upgrade-review','source_revision':value['source_revision'],
            'target_native_revision':value['target_native_revision'],'relay_source_revision':value['relay_source_revision'],
            'context':identity['context'],'program_ids':{'coordinator':profile['configuration']['worker']['coordinator'],
                'consumer':profile['configuration']['worker']['allowed_consumers'][0],'verifier':profile['configuration']['worker']['verifier'],
                'portal':identity['portal']},'quote':{'peak_lamports':value['peak_lamports'],'funding_transactions':0},
            'native':{'revision':'7'*40,'plan_sha256':'8'*64,'identity':{'context':identity['context']},'pid':1386853}}
        retained_plan={'version':1,'kind':'retained-er-vrf-upgrade','review_sha256':handoff.checksum(review),'review':review}
        retained_sha=handoff.checksum(retained_plan)
        atomic_json(control/'plan.json',retained_plan)
        atomic_json(control/'progress.json',{'version':1,'plan_sha256':retained_sha,'phase':'handoff-qualified'})
        atomic_json(state/'retained-upgrade.json',{'version':1,'plan_sha256':retained_sha,'source_revision':value['source_revision']})
        barriers={'artifacts':{'sha256':{'signer':value['signer']['binary_sha256']},'original_policy_sha256':value['retained_policy']['policy_sha256']},
            'stop-attempted':{},'frozen':{'audit':{'validation':{'input_snapshot_sha256':value['signer']['admissions_sha256']}}},
            'upload-attempted':{},'uploaded':{'view':value['coordinator_after']},'configured':{'configuration':value['coordinator_config']},
            'relay-frozen':{'state_sha256':value['relay_journal_sha256']},'install-attempted':{},
            'installed':{**value['signer'],'source_revision':value['source_revision']},'start-attempted':{},
            'ready':{'pid':value['signer']['pid'],'admissions_sha256':value['signer']['admissions_sha256'],
                'info':{'policy_sha256':profile['configuration']['signer']['policy_sha256'],'public_key':profile['configuration']['worker']['vrf_public_key']}}}
        for name,evidence in barriers.items():atomic_json(control/(name+'.json'),{'version':1,'plan_sha256':retained_sha,'evidence':evidence})
        atomic_json(control/'handoff-report.json',{'result':'passed','receipt_sha256':profile['retained_upgrade_receipt_sha256'],
            'native_service_actions':0,'callback_qualified':False})
        self.control=control
        return value,profile,previous,before,upgrade,files,accounts,commands

    def chained_fixture(self):
        parent,parent_profile,_,before,upgrade,files,accounts,commands=self.fixture()
        parent_control=self.control;state=handoff.ROOT.parent
        parent_sha=handoff.checksum(parent);parent_profile['retained_upgrade_receipt_sha256']=parent_sha
        handoff.ROOT.mkdir(mode=0o700)
        atomic_json(handoff.ROOT/(parent_sha+'.json'),parent)
        report=json.loads((parent_control/'handoff-report.json').read_text());report['receipt_sha256']=parent_sha
        atomic_json(parent_control/'handoff-report.json',report)
        parent_plan=json.loads((parent_control/'plan.json').read_text())
        parent_plan_sha=handoff.checksum(parent_plan)
        atomic_json(parent_control/'progress.json',{'version':1,'plan_sha256':parent_plan_sha,'phase':'callback-qualified'})
        qualification={'version':1,'result':'passed','plan_sha256':parent_plan_sha,'profile_sha256':'ab'*32,'receipt_sha256':parent_sha,
            'context':parent['identity']['context'],'session':parent['identity']['session'],'program_ids':parent_plan['review']['program_ids'],
            'fresh_pda':True,'request_closed':True,'verifier_cpi':True,'callback_output_matches':True,
            'native_service_actions':0,'program_submission_passes':0,'funding_transactions':0}
        atomic_json(parent_control/'callback-report.json',qualification)
        profile=copy.deepcopy(parent_profile);signer=profile['configuration']['signer']
        data_address=parent['coordinator_after']['programdata']
        updated=(3).to_bytes(4,'little')+(60).to_bytes(8,'little')+b'\x01'+bytes([11])*32+b'\x7fELFretained-next'
        updated_sha=hashlib.sha256(updated).hexdigest()
        accounts[data_address]['raw']=updated
        profile['configuration']['worker']['coordinator_programdata_sha256']=updated_sha
        signer.update(policy_sha256='99'*32,historical_policy_sha256=[parent_profile['configuration']['signer']['policy_sha256']])
        value=copy.deepcopy(parent)
        value.update(version=2,source_revision='5'*40,target_native_revision='6'*40,generation=2,
            parent_receipt_sha256=parent_sha,parent_profile_sha256=handoff.checksum(parent_profile),
            historical_policy_sha256=signer['historical_policy_sha256'],coordinator_elf_sha256=hashlib.sha256(updated[45:]).hexdigest(),
            old_configuration_sha256=relay.configuration_hash(parent_profile),new_configuration_sha256=relay.configuration_hash(profile),
            coordinator_before=parent['coordinator_after'],coordinator_after={**parent['coordinator_after'],'deployment_slot':60,'sha256':updated_sha})
        selected=handoff.checksum(value);profile['retained_upgrade_receipt_sha256']=selected
        atomic_json(handoff.ROOT/(selected+'.json'),value)
        round_root=state/'retained-upgrade-rounds'/'2'
        for path in (round_root.parent,round_root,round_root/'retained-upgrades',round_root/'retained-upgrades'/value['source_revision']):
            path.mkdir(mode=0o700)
        control=round_root/'retained-upgrades'/value['source_revision']
        review=copy.deepcopy(parent_plan['review']);review.update(source_revision=value['source_revision'],target_native_revision=value['target_native_revision'])
        review['original_profile_sha256']='ab'*32;review['parent_callback_report_sha256']=handoff.checksum(qualification)
        review['target_program_manifest']={'programs':{'vrf_coordinator.so':value['coordinator_elf_sha256']},'coordinator_features':['er']}
        review['handoff_chain']={'generation':2,'parent_generation':1,'parent_receipt_sha256':parent_sha,
            'parent_profile_sha256':handoff.checksum(parent_profile),'parent_plan_sha256':handoff.checksum(parent_plan),'parent_profile':parent_profile}
        plan={'version':1,'kind':'retained-er-vrf-upgrade','review_sha256':handoff.checksum(review),'review':review};plan_sha=handoff.checksum(plan)
        atomic_json(control/'plan.json',plan);atomic_json(control/'old-profile.json',parent_profile)
        atomic_json(control/'progress.json',{'version':1,'plan_sha256':plan_sha,'phase':'handoff-qualified'})
        atomic_json(round_root/'retained-upgrade.json',{'version':1,'plan_sha256':plan_sha,'source_revision':value['source_revision']})
        previous=plan_sha
        names=('artifacts','stop-attempted','frozen','upload-attempted','uploaded','configured','relay-frozen','install-attempted','installed','start-attempted','ready')
        for sequence,name in enumerate(names,1):
            evidence=json.loads((parent_control/(name+'.json')).read_text())['evidence']
            if name=='artifacts':evidence['sha256']['coordinator']=value['coordinator_elf_sha256']
            if name=='uploaded':evidence={'view':value['coordinator_after']}
            if name=='installed':evidence={**evidence,'source_revision':value['source_revision']}
            if name=='ready':evidence['info']['policy_sha256']=signer['policy_sha256']
            marker={'version':2,'plan_sha256':plan_sha,'sequence':sequence,'previous_sha256':previous,'evidence':evidence}
            atomic_json(control/(name+'.json'),marker);previous=handoff.checksum(marker)
        atomic_json(control/'handoff-report.json',{'result':'passed','receipt_sha256':selected,'native_service_actions':0,'callback_qualified':False})
        (control/'artifacts').mkdir(mode=0o700)
        (control/'artifacts/coordinator').write_bytes(updated[45:]);(control/'artifacts/coordinator').chmod(0o600)
        self.control=control;self.parent_control=parent_control
        binary=handoff.SIGNER_CURRENT.parent/value['source_revision']/'vrf-request-signer'
        files[str(binary)]={'uid':0,'mode':0o555,'sha256':value['signer']['binary_sha256']}
        execute=upgrade.ops.execute
        def current(command):
            if command[0]=='readlink':
                commands.append(list(map(str,command)));return str(binary.parent)+'\n'
            return execute(command)
        upgrade.ops.execute=current
        return value,profile,parent_profile,before,upgrade,commands

    def continued_fixture(self):
        value,profile,previous,before,upgrade,*_=self.fixture();control=self.control
        original_sha=handoff.checksum(json.loads((control/'plan.json').read_text()))
        atomic_json(control/'failure.json',{'version':1,'plan_sha256':original_sha,'evidence':{'phase':'uploaded','failure_type':'ValueError',
            'operator_reconciliation_required':True,'automatic_rollback':False,'signer_quarantine_verified':True}})
        root=control/'continuation';root.mkdir(mode=0o700);binary=b'\x7fELFmanaged-control'
        (root/'control').write_bytes(binary);(root/'control').chmod(0o500);binary_sha=hashlib.sha256(binary).hexdigest()
        diagnostic={'result':'passed','source_revision':'5'*40,'failed_source_revision':value['source_revision'],'plan_sha256':original_sha,
            'coordinator':value['coordinator_after'],'native_unchanged':True,'admissions_unchanged':True,'coordinator_configuration_unchanged':True,
            'deadline_intent_absent':True,'deadline_started_marker_absent':True,'unrelated_configuration_unchanged':True,
            'signer':{'active_state':'inactive','pid':0,'boot':'disabled','original_binding_unchanged':True},'release_allowed':False,'retry_allowed':False,
            'log':{'markers':{'required_arguments':1,'managed_control_usage':1,'er_control_usage':0,'required_session_context':2,'required_session':2,
                'rpc_send_failure':0,'signed_event':0,'signed_event_spaced':0,'receipt_event':0,'receipt_event_spaced':0}}}
        review={'version':1,'kind':'retained-er-vrf-post-upload-continuation-review','source_revision':'6'*40,
            'failed_source_revision':value['source_revision'],'original_plan_sha256':original_sha,'native_revision':value['target_native_revision'],
            'diagnostic_source_revision':'5'*40,'diagnostic_review_sha256':handoff.checksum(diagnostic),'diagnostic':diagnostic,
            'managed_control_sha256':binary_sha,'managed_control_abi':'devnet-control','remaining_signer_starts':1,
            'additional_program_submission_passes':0,'additional_funding_transactions':0}
        plan={'version':1,'kind':'retained-er-vrf-post-upload-continuation','review_sha256':handoff.checksum(review),'review':review};sha=handoff.checksum(plan)
        atomic_json(root/'plan.json',plan);atomic_json(root/'progress.json',{'version':1,'plan_sha256':sha,'phase':'qualified'})
        atomic_json(control/'continuation.json',{'version':1,'source_revision':review['source_revision'],'plan_sha256':sha})
        extra={'authorized':{'review_sha256':plan['review_sha256'],'diagnostic_review_sha256':review['diagnostic_review_sha256'],
            'additional_program_submission_passes':0,'additional_funding_transactions':0,'remaining_signer_starts':1},
            'control':{'sha256':binary_sha,'abi':'devnet-control'},'configuration-attempted':{}}
        for name in ('configured','relay-frozen','install-attempted','installed','start-attempted','ready'):
            extra[name]=json.loads((control/(name+'.json')).read_text())['evidence']
        for name,evidence in extra.items():atomic_json(root/(name+'.json'),{'version':1,'plan_sha256':sha,'evidence':evidence})
        atomic_json(root/'report.json',{'version':1,'kind':'retained-er-vrf-post-upload-continuation-report','result':'passed',
            'plan_sha256':sha,'original_plan_sha256':original_sha,'source_revision':review['source_revision'],'failed_source_revision':value['source_revision'],
            'diagnostic_review_sha256':review['diagnostic_review_sha256'],'signer_starts':1,'additional_program_submission_passes':0,
            'additional_funding_transactions':0,'native_service_actions':0,'handoff_receipt_sha256':profile['retained_upgrade_receipt_sha256'],'callback_qualified':False})
        return value,profile,previous,before,upgrade,root

    def reconciled_fixture(self):
        value,profile,previous,before,upgrade,root=self.continued_fixture()
        plan=json.loads((root/'plan.json').read_text());review=plan['review'];historical=review['diagnostic']
        original=json.loads((self.control/'plan.json').read_text())['review']['native'];current={**original,'pid':2236901}
        diagnostic={**historical,'source_revision':review['source_revision'],'native_unchanged':False,'native_binding':current,'native_original_binding':original}
        boot='746ebda9-5e03-413d-a7e3-253221d35ad0'
        evidence={'version':1,'kind':'native-restart-evidence','read_only':True,'service':'northstar-validator.service',
            'systemd':{'MainPID':'2236901','ActiveState':'active','SubState':'running','Restart':'no','NRestarts':'0','UnitFileState':'enabled',
                'ExecMainStartTimestamp':'Sat 2026-11-14 06:18:55 UTC','InvocationID':'9'*32},'boot':{'id':boot},
            'journals':{'unit':{'status':'classified','entry_limit_reached':False,'event_output_limited':False,
                'events':[{'event':name,'time':'2026-11-14T06:18:'+str(second)+'.000000+00:00','boot_id':boot.replace('-','')}
                    for name,second in (('stopping',32),('deactivated',53),('stopped',54),('starting',54),('started',55))]},
                'kernel':{'status':'classified','entry_limit_reached':False,'marker_counts':{}}},
            'package_history':{'unattended_dpkg':{'status':'classified','tail_limited':False,'record_output_limited':False,'records':[
                {'started':'2026-11-14T06:18:25','finished':'2026-11-14T06:18:55','package_families':['libc6'],
                    'needrestart_reference':True,'native_unit_reference':True,'native_restart_command_reference':True}]}},
            'raw_messages_included':False,'continuation_allowed':False,'baseline_refresh_allowed':False}
        reconciliation={'version':1,'kind':'retained-er-native-pid-reconciliation','source_revision':review['source_revision'],
            'original_plan_sha256':review['original_plan_sha256'],'original_native':original,'current_native':current,
            'historical_diagnostic_sha256':handoff.checksum(historical),'current_diagnostic':diagnostic,'current_diagnostic_sha256':handoff.checksum(diagnostic),
            'restart_evidence':evidence,'restart_evidence_sha256':handoff.checksum(evidence),'changed_native_fields':['pid'],
            'native_service_actions':0,'maintenance_policy_changed':False}
        review['native_pid_reconciliation']=reconciliation;plan['review_sha256']=handoff.checksum(review);sha=handoff.checksum(plan);digest=handoff.checksum(reconciliation)
        atomic_json(root/'plan.json',plan);atomic_json(root/'progress.json',{'version':1,'plan_sha256':sha,'phase':'qualified'})
        atomic_json(self.control/'continuation.json',{'version':1,'source_revision':review['source_revision'],'plan_sha256':sha})
        for name in ('authorized','control','configuration-attempted','configured','relay-frozen','install-attempted','installed','start-attempted','ready'):
            marker=json.loads((root/(name+'.json')).read_text());marker['plan_sha256']=sha
            if name=='authorized':marker['evidence'].update(review_sha256=plan['review_sha256'],native_pid_reconciliation_sha256=digest)
            atomic_json(root/(name+'.json'),marker)
        atomic_json(root/'native-reconciled.json',{'version':1,'plan_sha256':sha,'evidence':reconciliation})
        report=json.loads((root/'report.json').read_text());report.update(plan_sha256=sha,native_pid_reconciliation_sha256=digest);atomic_json(root/'report.json',report)
        return value,profile,previous,before,upgrade,root

    def test_chained_handoff_requires_qualified_parent_and_ordered_barrier_hashes(self):
        value,profile,_,_,_,commands=self.chained_fixture()
        handoff.validate_receipt(value);handoff.verify_controls(value,profile)
        self.assertEqual(commands,[])
        for name,field in (('uploaded','previous_sha256'),('start-attempted','sequence')):
            path=self.control/(name+'.json');saved=json.loads(path.read_text());changed=copy.deepcopy(saved)
            changed[field]='0'*64 if field=='previous_sha256' else 99
            atomic_json(path,changed)
            with self.subTest(name=name),self.assertRaises(ValueError):handoff.verify_controls(value,profile)
            atomic_json(path,saved)
        progress=self.parent_control/'progress.json';saved=json.loads(progress.read_text())
        atomic_json(progress,{**saved,'phase':'failed'})
        with self.assertRaises(ValueError):handoff.verify_controls(value,profile)
        self.assertEqual(commands,[])

    def test_chained_live_admission_rechecks_current_code_and_signer_without_service_actions(self):
        value,profile,previous,before,upgrade,commands=self.chained_fixture()
        handoff.admit(upgrade,profile,previous,before,False)
        self.assertEqual(upgrade.program_floor,value['coordinator_after']['deployment_slot'])
        self.assertTrue(all(command[0] in ('git','readlink','systemctl') for command in commands))
        self.assertTrue(all(command[:2]==['systemctl','show'] for command in commands if command[0]=='systemctl'))

    def upgraded_native_base_fixture(self):
        value,profile,previous,before,upgrade,commands=self.chained_fixture()
        upgrade.parent=handoff.ROOT.parent/'native-upgrades';upgrade.parent.mkdir(mode=0o700)
        root=upgrade.parent/('7'*40);root.mkdir(mode=0o700);control=root/'control';control.mkdir(mode=0o700)
        before['arguments'][0]=str(root/'runtime/bin/agave-validator');value['native_before']=copy.deepcopy(before)
        plan={'version':1,'kind':'native-upgrade','source_revision':root.name,'base_revision':upgrade.base.name,
            'base_plan_sha256':handoff.checksum(upgrade.base_plan),'identity':value['identity'],'desired':copy.deepcopy(before),'l1_floor':40}
        sha=handoff.checksum(plan);value.update(base_revision=root.name,base_plan_sha256=sha)
        atomic_json(control/'plan.json',plan)
        atomic_json(control/'progress.json',{'version':1,'plan_sha256':sha,'phase':'qualified'})
        atomic_json(control/'start-attempted.json',{'plan_sha256':sha,'l1_floor':50})
        atomic_json(control/'frozen.json',{'plan_sha256':sha})
        text=service_dropin(plan['desired']['arguments'],*[plan['desired']['state_environment'][key] for key in STATE_KEYS])
        atomic_json(control/'installed.json',{'sha256':hashlib.sha256(text.encode()).hexdigest()})
        atomic_json(control/'report.json',{'result':'passed','upgrade_plan_sha256':sha})
        selected=handoff.checksum(value);profile['retained_upgrade_receipt_sha256']=selected
        atomic_json(handoff.ROOT/(selected+'.json'),value)
        report=json.loads((self.control/'handoff-report.json').read_text());report['receipt_sha256']=selected
        atomic_json(self.control/'handoff-report.json',report)
        return value,profile,previous,before,upgrade,commands,control

    def test_chained_handoff_binds_a_qualified_native_upgrade_without_replacing_the_activation_base(self):
        value,profile,previous,before,upgrade,commands,control=self.upgraded_native_base_fixture()
        activation=copy.deepcopy(upgrade.base_plan)
        handoff.admit(upgrade,profile,previous,before,False)
        self.assertEqual(upgrade.base_plan,activation);self.assertNotEqual(value['base_revision'],upgrade.base.name)
        self.assertTrue(all(command[0] in ('git','readlink','systemctl') for command in commands))
        commands.clear()
        handoff.admit(upgrade,profile,profile,before,True)
        self.assertTrue(all(command[0] in ('git','readlink','systemctl') for command in commands))

    def test_chained_native_base_rejects_changed_activation_identity_service_or_private_namespace(self):
        value,_,_,_,upgrade,commands,control=self.upgraded_native_base_fixture()
        saved=json.loads((control/'plan.json').read_text())
        for field,changed in (('base_revision','9'*40),('base_plan_sha256','0'*64),
                              ('identity',{**saved['identity'],'session':'changed'}),
                              ('desired',{**saved['desired'],'uid':0})):
            plan={**saved,field:changed};atomic_json(control/'plan.json',plan)
            selected={**value,'base_plan_sha256':handoff.checksum(plan)}
            with self.subTest(field=field),self.assertRaises(ValueError):handoff.verify_native_base(upgrade,selected)
        atomic_json(control/'plan.json',saved)
        target=control.with_name('original-control');control.rename(target);control.symlink_to(target,target_is_directory=True)
        with self.assertRaises(ValueError):handoff.verify_native_base(upgrade,value)
        self.assertEqual(commands,[])

    def test_chained_native_base_requires_qualified_frozen_installed_and_started_evidence(self):
        value,profile,previous,before,upgrade,commands,control=self.upgraded_native_base_fixture()
        for name,changed in (('progress',{'version':1,'plan_sha256':value['base_plan_sha256'],'phase':'start-attempted'}),
                             ('start-attempted',{'plan_sha256':value['base_plan_sha256'],'l1_floor':0}),
                             ('frozen',{'plan_sha256':'0'*64}),('installed',{'sha256':'0'*64}),
                             ('report',{'result':'passed','upgrade_plan_sha256':'0'*64})):
            path=control/(name+'.json');saved=json.loads(path.read_text());atomic_json(path,changed)
            with self.subTest(name=name),self.assertRaises(ValueError):
                handoff.admit(upgrade,profile,previous,before,False)
            atomic_json(path,saved)
        self.assertEqual(commands,[])

    def recovered_callback_fixture(self, continued=False):
        value,profile,previous,before,upgrade,commands,native_control=self.upgraded_native_base_fixture()
        checked=handoff.verify_controls(value,profile); root=self.control/'qualification-recovery';root.mkdir(mode=0o700)
        control=b'\x7fELFqualification-control';control_sha=hashlib.sha256(control).hexdigest()
        native_plan=json.loads((native_control/'plan.json').read_text())
        native={'revision':native_plan['source_revision'],'plan_sha256':handoff.checksum(native_plan),'identity':value['identity'],'pid':19}
        review={'version':1,'kind':'chained-er-pre-request-qualification-recovery','source_revision':'9'*40,
            'failed_source_revision':value['source_revision'],'original_plan_sha256':checked['plan_sha256'],
            'original_review_sha256':checked['plan']['review_sha256'],'profile_sha256':'ab'*32,
            'receipt_sha256':profile['retained_upgrade_receipt_sha256'],'new_control_abi':'devnet-control','new_control_sha256':control_sha,
            'native':native,'remaining_signer_starts':1,'prior_callback_requests':0,'additional_native_service_actions':0,
            'additional_program_submission_passes':0,'additional_funding_transactions':0,
            'continuation':None}
        if continued:
            parent_review={**review,'source_revision':'8'*40}
            parent={'version':1,'kind':review['kind'],'review_sha256':handoff.checksum(parent_review),'review':parent_review}
            parent_sha=handoff.checksum(parent)
            atomic_json(root/'plan.json',parent)
            atomic_json(root/'progress.json',{'version':1,'plan_sha256':parent_sha,'phase':'failed'})
            atomic_json(root/'failure.json',{'version':1,'plan_sha256':parent_sha,'failure_type':'FileNotFoundError',
                        'operator_reconciliation_required':True,'automatic_rollback':False,'signer_quarantine_verified':True})
            atomic_json(self.control/'qualification-recovery.json',{'version':1,'plan_sha256':parent_sha,'source_revision':'8'*40})
            (root/'control').write_bytes(control);(root/'control').chmod(0o500)
            review['continuation']={'plan_sha256':parent_sha,'source_revision':'8'*40}
            root=root/'continuation';root.mkdir(mode=0o700)
        plan={'version':1,'kind':review['kind'],'review_sha256':handoff.checksum(review),'review':review};sha=handoff.checksum(plan)
        atomic_json(root/'plan.json',plan)
        pointer=(root.parent/'continuation.json') if continued else (self.control/'qualification-recovery.json')
        atomic_json(pointer,{'version':1,'plan_sha256':sha,'source_revision':review['source_revision']})
        atomic_json(root/'progress.json',{'version':1,'plan_sha256':sha,'phase':'qualified'})
        (root/'control').write_bytes(control);(root/'control').chmod(0o500)
        normal=lambda name:{'name':name,'fresh_pda':True,'request_closed':True,'verifier_cpi':True,'callback_output_matches':True}
        report={'version':2,'result':'passed','plan_sha256':checked['plan_sha256'],'profile_sha256':'ab'*32,
            'receipt_sha256':profile['retained_upgrade_receipt_sha256'],'context':value['identity']['context'],
            'session':value['identity']['session'],'program_ids':checked['plan']['review']['program_ids'],
            'fresh_pda':True,'request_closed':True,'verifier_cpi':True,'callback_output_matches':True,
            'native_service_actions':0,'program_submission_passes':0,'funding_transactions':0,
            'signer_recovery_starts':1,'qualification_controller_source_revision':review['source_revision'],
            'qualification_recovery_plan_sha256':sha,'cases':[normal('fresh-callback'),
                {'name':'callback-preflight-isolation','pending_intents':0,'consumer_unchanged':True},normal('unrelated-healthy-progress'),
                {'name':'expiry-and-close','request_closed':True,'pending_intents':0}]}
        atomic_json(root/'callback-report.json',report);atomic_json(self.control/'callback-report.json',report)
        atomic_json(self.control/'progress.json',{'version':1,'plan_sha256':checked['plan_sha256'],'phase':'callback-qualified'})
        evidence={'control':{'sha256':control_sha,'abi':'devnet-control','control_index_sha256':handoff.checksum({'version':1,'pending_programs':[],'records':{}})},
            'start-attempted':{'remaining_signer_starts':1,'native_service_actions':0,'program_submission_passes':0,'funding_transactions':0},
            'ready':{'pid':43,'info':{'public_key':profile['configuration']['worker']['vrf_public_key'],
                'policy_sha256':profile['configuration']['signer']['policy_sha256'],'commitment':'finalized_portal_checkpoint_membership','arbitrary_alpha':False}},
            'callbacks-attempted':{'original_plan_sha256':checked['plan_sha256'],'cases':[x['name'] for x in report['cases']]},
            'qualified':{'callback_report_sha256':handoff.checksum(report)}}
        previous_sha=sha
        for sequence,name in enumerate(('control','start-attempted','ready','callbacks-attempted','qualified'),1):
            marker={'version':1,'plan_sha256':sha,'sequence':sequence,'previous_sha256':previous_sha,'evidence':evidence[name]}
            atomic_json(root/(name+'.json'),marker);previous_sha=handoff.checksum(marker)
        execute=upgrade.ops.execute
        def current(command):
            result=execute(command)
            return result.replace('MainPID=9\n','MainPID=43\n') if command[0]=='systemctl' else result
        upgrade.ops.execute=current
        return value,profile,previous,before,upgrade,commands,root

    def test_carried_profile_requires_qualified_callback_recovery_before_accepting_its_new_signer_pid(self):
        for continued in (False,True):
            with self.subTest(continued=continued):
                value,profile,_,before,upgrade,commands,_=self.recovered_callback_fixture(continued)
                handoff.admit(upgrade,profile,profile,before,True)
                self.assertTrue(all(command[0] in ('git','readlink','systemctl') for command in commands))

    def test_carried_recovery_accepts_traversal_ancestors_but_keeps_controls_private(self):
        value,profile,_,before,upgrade,_,root=self.recovered_callback_fixture(True)
        plan=json.loads((root/'plan.json').read_text());revision=plan['review']['native']['revision']
        ancestors=(upgrade.parent,upgrade.parent/revision)
        for directory in ancestors:directory.chmod(0o711)
        handoff.admit(upgrade,profile,profile,before,True)
        for directory in ancestors:
            for mode in (0o755,0o701,0o770):
                directory.chmod(mode)
                with self.subTest(directory=directory.name,mode=mode),self.assertRaises(ValueError):
                    handoff.admit(upgrade,profile,profile,before,True)
            directory.chmod(0o711)
        control=upgrade.parent/revision/'control';control.chmod(0o711)
        with self.assertRaises(ValueError):handoff.admit(upgrade,profile,profile,before,True)

    def test_signer_recovery_never_relaxes_new_handoff_or_control_artifact_binding(self):
        value,profile,_,before,upgrade,_,root=self.recovered_callback_fixture(True)
        with self.assertRaises(ValueError):handoff.admit(upgrade,profile,profile,before,False)
        path=root/'control';path.chmod(0o700)
        with self.assertRaises(ValueError):handoff.admit(upgrade,profile,profile,before,True)
        path.chmod(0o500)
        marker=root/'ready.json';saved=json.loads(marker.read_text());atomic_json(marker,saved|{'version':True})
        with self.assertRaises(ValueError):handoff.admit(upgrade,profile,profile,before,True)
        atomic_json(marker,saved)
        path.chmod(0o700);path.write_bytes(b'\x7fELFchanged');path.chmod(0o500)
        with self.assertRaises(ValueError):handoff.admit(upgrade,profile,profile,before,True)

    def test_carried_recovery_rejects_changed_scope_or_missing_qualification_barriers(self):
        value,profile,_,before,upgrade,_,root=self.recovered_callback_fixture(True)
        for name in ('ready','start-attempted','qualified','progress'):
            path=root/(name+'.json');saved=json.loads(path.read_text());atomic_json(path,saved|{'plan_sha256':'0'*64})
            with self.subTest(name=name),self.assertRaises(ValueError):handoff.admit(upgrade,profile,profile,before,True)
            atomic_json(path,saved)
        report=json.loads((self.control/'callback-report.json').read_text())
        atomic_json(self.control/'callback-report.json',{**report,'funding_transactions':1})
        with self.assertRaises(ValueError):handoff.admit(upgrade,profile,profile,before,True)

    def test_chained_handoff_requires_truthful_parent_callback_qualification(self):
        value,profile,_,_,_,commands=self.chained_fixture()
        path=self.parent_control/'callback-report.json';saved=json.loads(path.read_text())
        for field,changed in (('request_closed',False),('verifier_cpi',False),('native_service_actions',1),('receipt_sha256','0'*64)):
            atomic_json(path,{**saved,field:changed})
            with self.subTest(field=field),self.assertRaises(ValueError):handoff.verify_controls(value,profile)
        atomic_json(path,saved);path.unlink()
        with self.assertRaises((ValueError,FileNotFoundError)):handoff.verify_controls(value,profile)
        self.assertEqual(commands,[])

    def test_chained_frozen_coordinator_rejects_changed_bytes_modes_and_symlinks(self):
        value,_,_,_,_,_=self.chained_fixture()
        path=self.control/'artifacts/coordinator';saved=path.read_bytes()
        self.assertEqual(handoff.frozen_coordinator(self.control,value['coordinator_elf_sha256']),saved)
        path.chmod(0o644)
        with self.assertRaises(ValueError):handoff.frozen_coordinator(self.control,value['coordinator_elf_sha256'])
        path.chmod(0o600);path.write_bytes(saved+b'changed')
        with self.assertRaises(ValueError):handoff.frozen_coordinator(self.control,value['coordinator_elf_sha256'])
        target=path.with_name('retained');path.rename(target);path.symlink_to(target)
        with self.assertRaises(OSError):handoff.frozen_coordinator(self.control,value['coordinator_elf_sha256'])

    def test_chained_handoff_rejects_changed_origin_history_or_parent_profile(self):
        value,profile,_,_,_,_=self.chained_fixture()
        for change in ({'generation':3},{'parent_receipt_sha256':'0'*64},
                       {'historical_policy_sha256':[]},{'historical_policy_sha256':['66'*32,'66'*32]}):
            changed=copy.deepcopy(value);changed.update(change)
            with self.subTest(change=change),self.assertRaises(ValueError):handoff.validate_receipt(changed)
        changed=copy.deepcopy(profile);changed['configuration']['signer']['retained_policy']['policy_sha256']='88'*32
        with self.assertRaises(ValueError):handoff.verify_controls(value,changed)
        path=self.control/'old-profile.json';saved=json.loads(path.read_text());saved['configuration']['worker']['max_records']=127
        atomic_json(path,saved)
        with self.assertRaises(ValueError):handoff.verify_controls(value,profile)

    def test_reconciled_pid_requires_explicit_plan_bound_evidence(self):
        value,profile,previous,before,upgrade,root=self.reconciled_fixture();original=(self.control/'plan.json').read_bytes()
        with patch.object(handoff,'read_receipt',return_value=value):handoff.admit(upgrade,profile,previous,before,False)
        self.assertEqual((self.control/'plan.json').read_bytes(),original)
        (root/'native-reconciled.json').unlink()
        with patch.object(handoff,'read_receipt',return_value=value),self.assertRaises((OSError,ValueError)):
            handoff.admit(upgrade,profile,previous,before,False)

    def test_pid_reconciliation_rejects_other_changes_and_incomplete_maintenance_proof(self):
        for mode in ('other_binding','unchanged_claim','missing_restart_command'):
            with self.subTest(mode=mode):
                *_,root=self.reconciled_fixture();plan=json.loads((root/'plan.json').read_text());review=plan['review'];value=review['native_pid_reconciliation']
                if mode=='other_binding':
                    value['current_native']['revision']='0'*40;value['current_diagnostic']['native_binding']['revision']='0'*40
                elif mode=='unchanged_claim':value['current_diagnostic']['native_unchanged']=True
                else:value['restart_evidence']['package_history']['unattended_dpkg']['records'][0]['native_restart_command_reference']=False
                value['current_diagnostic_sha256']=handoff.checksum(value['current_diagnostic']);value['restart_evidence_sha256']=handoff.checksum(value['restart_evidence'])
                original=json.loads((self.control/'plan.json').read_text())
                with self.assertRaises(ValueError):handoff.validate_pid_reconciliation(review,original)

    def test_qualified_continuation_preserves_original_receipt_and_rejects_extra_actions(self):
        value,profile,previous,before,upgrade,root=self.continued_fixture()
        with patch.object(handoff,'read_receipt',return_value=value):handoff.admit(upgrade,profile,previous,before,False)
        original=json.loads((root/'report.json').read_text())
        for name in ('additional_program_submission_passes','additional_funding_transactions','signer_starts'):
            atomic_json(root/'report.json',{**original,name:2})
            with self.subTest(name=name),patch.object(handoff,'read_receipt',return_value=value),self.assertRaises(ValueError):
                handoff.admit(upgrade,profile,previous,before,False)
        atomic_json(root/'report.json',original);marker=json.loads((root/'start-attempted.json').read_text())
        atomic_json(root/'start-attempted.json',{**marker,'plan_sha256':'0'*64})
        with patch.object(handoff,'read_receipt',return_value=value),self.assertRaises(ValueError):handoff.admit(upgrade,profile,previous,before,False)

    def test_receipt_requires_typed_scope_counts_and_retained_native_binding(self):
        value,*_=self.fixture();handoff.validate_receipt(value)
        for name,replacement in (('native_service_actions',1),('funding_transactions',1),('program_submission_passes',2),
                                 ('signer_starts',True),('peak_lamports',handoff.LIMIT+1),('native_before',None)):
            changed=copy.deepcopy(value);changed[name]=replacement
            with self.subTest(name=name),self.assertRaises(ValueError):handoff.validate_receipt(changed)
        for name in ('programdata','deployment_slot','sha256'):
            changed=copy.deepcopy(value);changed['coordinator_after'][name]=changed['coordinator_before'][name]
            if name=='programdata':changed['coordinator_after'][name]=public_text(bytes([14])*32)
            with self.subTest(name=name),self.assertRaises(ValueError):handoff.validate_receipt(changed)
        changed=copy.deepcopy(value);changed['coordinator_config']['max_deadline_slots']=1000
        with self.assertRaises(ValueError):handoff.validate_receipt(changed)

    def test_new_handoff_checks_finalized_code_frozen_journals_and_signer_without_mutation(self):
        value,profile,previous,before,upgrade,files,accounts,commands=self.fixture()
        with patch.object(handoff,'read_receipt',return_value=value):handoff.admit(upgrade,profile,previous,before,False)
        self.assertEqual(upgrade.program_floor,50)
        self.assertTrue(all(command[0] in ('git','readlink','systemctl') for command in commands))
        files[str(handoff.ADMISSIONS)]['sha256']='00'*32
        with patch.object(handoff,'read_receipt',return_value=value),self.assertRaises(ValueError):
            handoff.admit(upgrade,profile,previous,before,False)
        files[str(handoff.ADMISSIONS)]['sha256']=value['signer']['admissions_sha256']
        accounts[value['coordinator_after']['programdata']]['raw']+=b'changed'
        with patch.object(handoff,'read_receipt',return_value=value),self.assertRaises(ValueError):
            handoff.admit(upgrade,profile,previous,before,False)

    def confirmed_restart_fixture(self):
        value, previous, _, before, upgrade, files, _, _ = self.fixture()
        profile = copy.deepcopy(previous)
        profile['configuration']['version'] = 2
        profile['confirmed_signer'] = {key: value['signer'][key] for key in ('binary_sha256', 'unit_sha256', 'pid')}
        profile['confirmed_signer']['source_revision'] = value['source_revision']
        profile['confirmed_signer']['relay_source_revision'] = value['relay_source_revision']
        worker = profile['configuration']['worker']
        digest, commitment = relay.expected_signer(profile)
        state = {'pid': 43, 'invocation_id': 'ab' * 16}
        attested = {**state, 'uid': files[str(handoff.ADMISSIONS)]['uid'], 'binary_sha256': value['signer']['binary_sha256'],
                    'info': {'version': 1, 'public_key': worker['vrf_public_key'], 'policy_sha256': digest,
                             'commitment': commitment, 'arbitrary_alpha': False}}
        execute = upgrade.ops.execute

        def running(command, **_):
            if command[:2] == ['sudo', '-n']:
                self.assertEqual(list(map(str, command[-2:])), ['confirmed-signer-runtime', value['source_revision']])
                return json.dumps(attested)
            result = execute(command)
            if command[0] == 'systemctl':
                return (result.replace('MainPID=9\n', f'MainPID={state["pid"]}\n')
                        .replace(' ; }', f' --confirmed-er-rpc {worker["rpc_url"]} ; }}')
                        + f'InvocationID={state["invocation_id"]}\n')
            return result

        upgrade.ops.execute = running
        return value, profile, previous, before, upgrade, files, state, attested

    def test_carried_confirmed_profile_reverifies_unchanged_signer_after_restart(self):
        value, profile, _, before, upgrade, files, state, _ = self.confirmed_restart_fixture()
        files[str(handoff.ADMISSIONS)]['sha256'] = '00' * 32
        files[str(relay.JOURNAL/'public-state.json')]['sha256'] = '00' * 32
        with patch.object(handoff, 'read_receipt', return_value=value):
            handoff.admit(upgrade, profile, profile, before, True)
        self.assertEqual(upgrade.program_floor, 50)
        self.assertNotEqual(state['pid'], profile['confirmed_signer']['pid'])
        self.assertEqual(profile['confirmed_signer']['pid'], value['signer']['pid'])

    def test_new_confirmed_handoff_still_requires_reviewed_pid(self):
        value, profile, previous, before, upgrade, _, _, _ = self.confirmed_restart_fixture()
        with patch.object(handoff, 'read_receipt', return_value=value), self.assertRaisesRegex(ValueError, 'handoff PID differs'):
            handoff.admit(upgrade, profile, previous, before, False)

    def test_carried_confirmed_profile_rejects_runtime_or_policy_drift(self):
        value, profile, _, before, upgrade, _, state, attested = self.confirmed_restart_fixture()
        cases = ((attested, 'pid', 44), (attested, 'invocation_id', 'cd'*16), (attested, 'uid', 1000),
                 (attested, 'binary_sha256', '00'*32), (attested['info'], 'policy_sha256', '00'*32),
                 (attested['info'], 'commitment', 'finalized_portal_checkpoint_membership'),
                 (attested['info'], 'arbitrary_alpha', True))
        with patch.object(handoff, 'read_receipt', return_value=value):
            for target, key, wrong in cases:
                with self.subTest(key=key), patch.dict(target, {key: wrong}), self.assertRaises(ValueError):
                    handoff.admit(upgrade, profile, profile, before, True)
            handoff.admit(upgrade, profile, profile, before, True)
            state.update(pid=44, invocation_id='cd'*16)
            attested.update(state)
            with self.assertRaisesRegex(ValueError, 'invocation changed during the Native upgrade'):
                handoff.admit(upgrade, profile, profile, before, True)

    def test_confirmed_runtime_binds_the_running_elf_and_authentication_to_one_invocation(self):
        source = '3'*40
        pid, uid = 43, os.getuid() or 65000
        with tempfile.TemporaryDirectory() as temporary, patch.object(handoff.os, 'geteuid', return_value=0):
            root = Path(temporary)
            binary = root/source/'vrf-request-signer'
            binary.parent.mkdir(); binary.write_bytes(b'\x7fELFfixture'); binary.chmod(0o500)
            journal = root/'admissions.json'
            journal.write_bytes(b'{}'); journal.chmod(0o600)
            proc = root/'proc'/str(pid)
            proc.mkdir(parents=True)
            (proc/'exe').symlink_to(binary)
            (proc/'status').write_text(f'Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n')
            current = root/'current'
            lstat = Path.lstat

            def owned(path):
                observed = lstat(path)
                if path in (binary, journal):
                    return SimpleNamespace(st_mode=observed.st_mode, st_dev=observed.st_dev, st_ino=observed.st_ino,
                                           st_uid=0 if path == binary else uid)
                return observed

            with patch.object(handoff, 'SIGNER_CURRENT', current), patch.object(handoff, 'ADMISSIONS', journal), \
                    patch.object(handoff, 'PROC', proc.parent), patch.object(Path, 'lstat', owned), \
                    patch.object(relay, 'public_info', return_value={'fixture': True}) as info:
                command = handoff.signer_command('http://127.0.0.1:8910')
                (proc/'cmdline').write_bytes(b'\0'.join(map(os.fsencode, command))+b'\0')
                invocation = 'ab'*16
                show = (f'MainPID={pid}\nInvocationID={invocation}\nFragmentPath={handoff.SIGNER_UNIT}\n'
                        'DropInPaths=\nActiveState=active\nSubState=running\nDynamicUser=yes\nRestart=no\nNRestarts=0\n'
                        'ExecStart={ argv[]='+' '.join(command)+' ; }\n')
                with patch.object(handoff.subprocess, 'check_output', side_effect=[show, show]):
                    self.assertEqual(handoff.confirmed_signer_runtime(source),
                                     {'pid': pid, 'invocation_id': invocation, 'uid': uid,
                                      'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(), 'info': {'fixture': True}})
                with patch.object(handoff.subprocess, 'check_output', side_effect=[show, show.replace(invocation, 'cd'*16)]), \
                        self.assertRaisesRegex(ValueError, 'changed during authenticated inspection'):
                    handoff.confirmed_signer_runtime(source)
                for changed in (show.replace('DropInPaths=\n', 'DropInPaths=/new.conf\n'),
                                show.replace('--confirmed-er-rpc', '--other-rpc')):
                    with self.subTest(runtime=changed), patch.object(handoff.subprocess, 'check_output', return_value=changed), \
                            self.assertRaises(ValueError):
                        handoff.confirmed_signer_runtime(source)
                other = root/'same-bytes'
                other.write_bytes(binary.read_bytes())
                (proc/'exe').unlink(); (proc/'exe').symlink_to(other)
                with patch.object(handoff.subprocess, 'check_output', return_value=show), self.assertRaisesRegex(ValueError, 'pinned executable'):
                    handoff.confirmed_signer_runtime(source)
                self.assertEqual(info.call_count, 2)

    def test_receipt_needs_qualified_plan_bound_install_start_and_report_evidence(self):
        value,profile,previous,before,upgrade,*_=self.fixture()
        progress=json.loads((self.control/'progress.json').read_text())
        atomic_json(self.control/'progress.json',{**progress,'phase':'failed'})
        with patch.object(handoff,'read_receipt',return_value=value),self.assertRaises((OSError,ValueError)):
            handoff.admit(upgrade,profile,previous,before,False)
        atomic_json(self.control/'progress.json',progress)
        original=(self.control/'start-attempted.json').read_bytes();(self.control/'start-attempted.json').unlink()
        with patch.object(handoff,'read_receipt',return_value=value),self.assertRaises((OSError,ValueError)):
            handoff.admit(upgrade,profile,previous,before,False)
        (self.control/'start-attempted.json').write_bytes(original);(self.control/'start-attempted.json').chmod(0o600)
        marker=json.loads((self.control/'installed.json').read_text())
        atomic_json(self.control/'installed.json',{**marker,'plan_sha256':'0'*64})
        with patch.object(handoff,'read_receipt',return_value=value),self.assertRaises((OSError,ValueError)):
            handoff.admit(upgrade,profile,previous,before,False)

    def test_failed_handoff_cannot_be_qualified_without_a_bound_continuation(self):
        value,profile,previous,before,upgrade,*_=self.fixture()
        sha=handoff.checksum(json.loads((self.control/'plan.json').read_text()))
        atomic_json(self.control/'failure.json',{'version':1,'plan_sha256':sha,'evidence':{'phase':'uploaded','failure_type':'ValueError',
            'operator_reconciliation_required':True,'automatic_rollback':False,'signer_quarantine_verified':True}})
        with patch.object(handoff,'read_receipt',return_value=value),self.assertRaises((OSError,ValueError)):
            handoff.admit(upgrade,profile,previous,before,False)

    def test_carried_receipt_allows_new_admissions_but_not_changed_signer_artifacts(self):
        value,profile,previous,before,upgrade,files,*_=self.fixture()
        files[str(handoff.ADMISSIONS)]['sha256']='00'*32
        files[str(relay.JOURNAL/'public-state.json')]['sha256']='00'*32
        with patch.object(handoff,'read_receipt',return_value=value):handoff.admit(upgrade,profile,profile,before,True)
        files[str(handoff.SIGNER_CONFIG)]['sha256']='00'*32
        with patch.object(handoff,'read_receipt',return_value=value),self.assertRaises(ValueError):
            handoff.admit(upgrade,profile,profile,before,True)


if __name__=='__main__':unittest.main()
