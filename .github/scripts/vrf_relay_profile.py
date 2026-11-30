"""Sonic: Immutable remote-only relay configuration for retained native upgrades."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit
from continuity_rollout_state import canonical, immutable_json, require

PROFILE = Path("/solana/northstar/vrf-isolated/profile.json")
JOURNAL = Path("/solana/northstar/vrf-isolated/relay-journal")
# Sonic: a direct-L1 relay keeps its own journal; its binding differs from the checkpoint relay's.
L1_JOURNAL = Path("/solana/northstar/vrf-isolated/l1-relay-journal")
DEVNET_L1_GENESIS = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"
FULFILLER = Path("/etc/northstar-vrf-relay/fulfiller.json")
BEARER = Path("/etc/northstar-vrf-relay/bearer")
CREDENTIALS = "/run/northstar-vrf-relay/"
FLAG = "--vrf-relay-config"


def read_profile(path, expected):
    require(isinstance(expected,str) and re.fullmatch("[0-9a-f]{64}",expected),"relay source digest is required")
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(descriptor,"rb") as stream:
        info=os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077,"relay source must be private regular state")
        raw=stream.read(65537)
    require(len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==expected,"relay source digest differs")
    value=json.loads(raw)
    require(isinstance(value,dict) and set(value) in ({"version","context","configuration"},
            {"version","context","configuration","retained_upgrade_receipt_sha256"})
            and type(value["version"]) is int and value["version"]==1,"relay source schema differs")
    return value


def mode(profile):
    """Sonic: "checkpoint" serves ER requests after settlement; "l1" serves L1 requests directly."""
    value=profile["configuration"].get("mode","checkpoint")
    require(value in ("checkpoint","l1"),"unknown relay mode")
    return value


def journal(profile):
    return L1_JOURNAL if profile is not None and mode(profile)=="l1" else JOURNAL


def l1_pubsub(l1_rpc):
    url=urlsplit(l1_rpc)
    require(url.scheme=="http" and url.hostname=="127.0.0.1" and url.port and url.path in ("","/"),"direct-L1 relay requires this host's loopback L1 RPC")
    return "ws://127.0.0.1:"+str(url.port+1)


def validate(profile, identity, genesis, l1_rpc, er_rpc):
    require(profile.get("version")==1 and profile.get("context")==identity["context"],"relay retained context differs")
    config=profile.get("configuration")
    require(isinstance(config,dict) and set(config) in ({"version","worker","signer"},{"version","mode","worker","signer"})
            and config["version"]==1,"relay configuration schema differs")
    direct_l1=mode(profile)=="l1"
    require(not direct_l1 or config["mode"]=="l1","explicit relay mode must be l1")
    worker,signer=config["worker"],config["signer"]
    allowed={"network","rpc_url","ws_url","expected_genesis","l1_rpc_url","er_session","er_session_context","coordinator","verifier","coordinator_programdata_sha256","verifier_programdata_sha256","vrf_public_key","fulfiller","signer_file","state_dir","commitment","allowed_consumers","request_addresses","allow_store","poll_ms","max_attempts","max_records"}
    if direct_l1:
        # Requests, fulfillment and callbacks use this validator's own L1 JSON-RPC and PubSub.
        require(isinstance(worker,dict) and allowed-{"er_session_context","request_addresses"} <= set(worker) <= allowed-{"er_session_context"}
                and "vrf_key_file" not in worker,"relay cannot receive a VRF credential or incomplete settings")
        require(worker.get("network")=="devnet_l1" and worker.get("rpc_url")==l1_rpc and worker.get("ws_url")==l1_pubsub(l1_rpc)
                and worker.get("expected_genesis")==DEVNET_L1_GENESIS and worker.get("l1_rpc_url") is None
                and worker.get("er_session") is None and not worker.get("request_addresses"),"direct-L1 relay endpoint binding differs")
        require("retained_policy" not in signer and "historical_policy_sha256" not in signer,"direct-L1 relay has no retained signer handoff")
    else:
        require(isinstance(worker,dict) and allowed-{"ws_url","request_addresses"} <= set(worker) <= allowed
                and "vrf_key_file" not in worker,"relay cannot receive a VRF credential or incomplete settings")
        require(worker.get("network")=="devnet_er" and worker.get("rpc_url")==er_rpc and worker.get("l1_rpc_url")==l1_rpc
                and worker.get("expected_genesis")==genesis and worker.get("er_session")==identity["session"]
                and worker.get("er_session_context")==identity["context"] and not worker.get("ws_url") and not worker.get("request_addresses"),"relay endpoint/session binding differs")
    require(isinstance(worker.get("allowed_consumers"),list),"relay callback list differs")
    roles=[worker.get(name) for name in ("coordinator","verifier","vrf_public_key","fulfiller")]+worker["allowed_consumers"]
    alphabet="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    for address in roles:
        require(isinstance(address,str) and 32<=len(address)<=44 and all(c in alphabet for c in address),"relay public identity differs")
        number=0
        for char in address: number=number*58+alphabet.index(char)
        require(number>0 and (number.bit_length()+7)//8+len(address)-len(address.lstrip("1"))==32,"relay public identity must encode 32 nonzero bytes")
    require(len(set(roles))==len(roles) and worker["coordinator"]!="9XHn4tU6H6gibio4omC9Xs2ZCXyqrhTzY3FRidsHuGgm", "relay requires dedicated identities, not the public L1 coordinator")
    require(worker.get("signer_file")==CREDENTIALS+"vrf-relay-fulfiller" and worker.get("state_dir")==str(journal(profile))
            and worker.get("fulfiller")!=worker.get("vrf_public_key") and worker.get("commitment")=="confirmed","relay wallet/journal policy differs")
    require(worker.get("allow_store") is False and isinstance(worker.get("allowed_consumers"),list) and len(worker["allowed_consumers"])==1
            and type(worker.get("poll_ms")) is int and 2000<=worker["poll_ms"]<=10000
            and type(worker.get("max_attempts")) is int and 1<=worker["max_attempts"]<=2
            and type(worker.get("max_records")) is int and 1<=worker["max_records"]<=128,"relay callback/delivery policy differs")
    signer_fields={"url","bearer_token_file","policy_sha256"}
    require(isinstance(signer,dict) and signer_fields<=set(signer)<=signer_fields|{'retained_policy','historical_policy_sha256'}
            and signer["url"]=="http://127.0.0.1:9030" and signer["bearer_token_file"]==CREDENTIALS+"vrf-relay-bearer"
            and isinstance(signer["policy_sha256"],str) and re.fullmatch("[0-9a-f]{64}",signer["policy_sha256"]),"isolated signer binding differs")
    retained='retained_policy' in signer
    require(set(profile)==({'version','context','configuration','retained_upgrade_receipt_sha256'} if retained
                         else {'version','context','configuration'}),'retained relay receipt selection differs')
    if retained:
        binding=signer['retained_policy']
        require(isinstance(binding,dict) and set(binding)=={'policy_sha256','coordinator_programdata_sha256'}
                and all(isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value) for value in binding.values())
                and binding['policy_sha256']!=signer['policy_sha256']
                and binding['coordinator_programdata_sha256']!=worker['coordinator_programdata_sha256'],
                'retained relay binding differs')
        require(isinstance(profile['retained_upgrade_receipt_sha256'],str)
                and re.fullmatch('[0-9a-f]{64}',profile['retained_upgrade_receipt_sha256']),'retained relay receipt digest differs')
    if 'historical_policy_sha256' in signer:
        history=signer['historical_policy_sha256']
        require(retained and isinstance(history,list) and 1<=len(history)<=16
                and all(isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value) and value!='0'*64 for value in history)
                and len(set(history))==len(history) and signer['policy_sha256'] not in history
                and signer['retained_policy']['policy_sha256'] not in history,'historical receipt policy scope differs')
    for name in ("coordinator_programdata_sha256","verifier_programdata_sha256"):
        require(re.fullmatch("[0-9a-f]{64}",worker.get(name,"")),"relay program digest differs")
    return config


def retained_transition(previous,profile):
    if previous==profile:return True
    if mode(profile)=="l1":
        # Sonic: switching to direct-L1 starts a fresh relay journal; it is not a retained handoff.
        require(previous is None or mode(previous)=="checkpoint","an active direct-L1 relay cannot change in place")
        return False
    require(previous is None or mode(previous)=="checkpoint","a direct-L1 relay cannot return to checkpoint mode")
    retained=profile['configuration']['signer'].get('retained_policy')
    if previous is None:
        require(retained is None,'retained relay requires a qualified previous profile')
        return False
    require(retained is not None,'active relay changes require a supported retained handoff')
    old=previous['configuration'];current=profile['configuration']
    expected_binding=old['signer'].get('retained_policy') or {
        'policy_sha256':old['signer']['policy_sha256'],
        'coordinator_programdata_sha256':old['worker']['coordinator_programdata_sha256']}
    history=old['signer'].get('historical_policy_sha256',[])
    require(isinstance(history,list),'prior historical receipt policy schema differs')
    history=list(history)
    if old['signer']['policy_sha256']!=expected_binding['policy_sha256']:history.append(old['signer']['policy_sha256'])
    require(len(history)<=16 and len(set(history))==len(history)
            and current['signer']['policy_sha256'] not in [expected_binding['policy_sha256'],*history]
            and current['worker']['coordinator_programdata_sha256']!=old['worker']['coordinator_programdata_sha256'],
            'retained handoff cannot repeat or restore a previous policy')
    signer={**old['signer'],'policy_sha256':current['signer']['policy_sha256'],'retained_policy':expected_binding}
    if history:signer['historical_policy_sha256']=history
    expected={**previous,'retained_upgrade_receipt_sha256':profile.get('retained_upgrade_receipt_sha256'),
        'configuration':{**old,'worker':{**old['worker'],'coordinator_programdata_sha256':current['worker']['coordinator_programdata_sha256']},
            'signer':signer}}
    require(profile==expected and retained==expected_binding,'retained relay handoff changed delivery or authority scope')
    return False


def admit(upgrade,profile,previous,before):
    require(type(before.get('uid')) is int and before['uid']>0,'Native relay must not run as the signer key owner')
    carried=retained_transition(previous,profile)
    if 'retained_policy' not in profile['configuration']['signer']:return
    from vrf_relay_handoff import admit as admit_handoff
    admit_handoff(upgrade,profile,previous,before,carried)


def arguments(original, config, previous=None):
    require(Path(config).is_absolute(),"managed relay configuration path must be absolute")
    result=[]; found=[]; index=0
    while index<len(original):
        value=original[index]
        if value==FLAG or value.startswith(FLAG+"="):
            width=2 if value==FLAG else 1
            require(width==1 or index+1<len(original),"relay argument is missing")
            found.append(original[index+1] if width==2 else value.split("=",1)[1]); index+=width
        else: result.append(value); index+=1
    require(found==([str(previous)] if previous else []),"unknown or duplicated retained relay configuration")
    return [*result,FLAG,str(config)]


def hardening():
    return ("NoNewPrivileges=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\n"
            "LoadCredential=vrf-relay-fulfiller:"+str(FULFILLER)+"\n"
            "LoadCredential=vrf-relay-bearer:"+str(BEARER)+"\n"
            "RuntimeDirectory=northstar-vrf-relay\nRuntimeDirectoryMode=0700\n"
            "ExecStartPre=/usr/bin/install -m 0400 %d/vrf-relay-fulfiller %t/northstar-vrf-relay/vrf-relay-fulfiller\n"
            "ExecStartPre=/usr/bin/install -m 0400 %d/vrf-relay-bearer %t/northstar-vrf-relay/vrf-relay-bearer\n"
            "InaccessiblePaths=-/etc/northstar-vrf-request-signer -/run/credentials/northstar-vrf-request-signer.service -/run/northstar-vrf-request-signer "
            "-/var/lib/private/northstar-vrf-request-signer -/run/docker.sock -/run/podman/podman.sock -/nix/var/nix/daemon-socket\n")


def configuration_hash(profile):
    return hashlib.sha256(canonical(profile["configuration"])+b"\n").hexdigest()


def preflight(upgrade, profile):
    sources=upgrade.inspect([FULFILLER,BEARER])
    require(all(sources[str(path)].get("mode")==0o400 and sources[str(path)].get("uid")==0 for path in (FULFILLER,BEARER)),"relay credentials must be root-owned private regular files")
    values=upgrade.ops.execute(["systemctl","show","--property=DynamicUser,ActiveState,SubState,MainPID,Restart,NRestarts","northstar-vrf-request-signer.service"])
    properties=dict(line.split("=",1) for line in values.splitlines() if "=" in line)
    require(properties.get("DynamicUser")=="yes" and properties.get("ActiveState")=="active" and properties.get("SubState")=="running"
            and properties.get("Restart")=="no" and properties.get("NRestarts")=="0" and properties.get("MainPID", "0").isdigit()
            and int(properties["MainPID"])>0,"isolated signer service is not independently ready")
    info=json.loads(upgrade.ops.execute(["sudo","-n","python3","-B",Path(__file__).resolve(),"info"]))
    direct_l1=mode(profile)=="l1"
    require(info.get("version")==(2 if direct_l1 else 1) and info.get("public_key")==profile["configuration"]["worker"]["vrf_public_key"]
            and info.get("policy_sha256")==profile["configuration"]["signer"]["policy_sha256"]
            and info.get("commitment")==("confirmed_l1_request" if direct_l1 else "finalized_portal_checkpoint_membership")
            and info.get("arbitrary_alpha") is False,"isolated signer policy differs")


def install(upgrade):
    profile=upgrade.plan.get("vrf_relay")
    if profile is None:return
    uid,gid=str(upgrade.plan["before"]["uid"]),str(upgrade.plan["before"]["gid"])
    sources=upgrade.inspect([FULFILLER,BEARER])
    require(all(sources[str(path)].get("mode")==0o400 and sources[str(path)].get("uid")==0 for path in (FULFILLER,BEARER)),"relay credentials must be root-owned private regular files")
    path=upgrade.runtime/"vrf-relay.json"
    source=upgrade.control/"vrf-relay.json"
    immutable_json(source,profile["configuration"])
    relay_journal=journal(profile)
    observed=upgrade.inspect([path,relay_journal])
    if observed[str(path)].get("absent"):
        upgrade.ops.execute(["sudo","-n","install","-m","400","-o",uid,"-g",gid,source,path])
    else:
        require(observed[str(path)].get("sha256")==configuration_hash(profile) and observed[str(path)].get("uid")==int(uid)
                and observed[str(path)].get("mode")==0o400,"installed relay configuration differs")
    if observed[str(relay_journal)].get("absent"):
        upgrade.ops.execute(["sudo","-n","install","-d","-m","700","-o",uid,"-g",gid,relay_journal])
    else:
        require(observed[str(relay_journal)].get("directory") is True and observed[str(relay_journal)].get("uid")==int(uid)
                and observed[str(relay_journal)].get("mode")==0o700,"relay journal ownership differs")
    upgrade.ops.flush([path,source,relay_journal,relay_journal.parent])


def verify(upgrade):
    profile=upgrade.plan.get("vrf_relay")
    if profile is None:return
    require(type(upgrade.plan['before']['uid']) is int and upgrade.plan['before']['uid']>0,
            'Native relay must not run as the signer key owner')
    preflight(upgrade,profile)
    if 'retained_policy' in profile['configuration']['signer']:
        from vrf_relay_handoff import admit as admit_handoff
        admit_handoff(upgrade,profile,None,upgrade.plan['before'],True)
    path=upgrade.runtime/"vrf-relay.json"
    value=upgrade.inspect([path])[str(path)]
    require(value.get("sha256")==configuration_hash(profile) and value.get("mode")==0o400
            and value.get("uid")==upgrade.plan["before"]["uid"],"managed relay configuration changed")
    effective=upgrade.ops.execute(["systemctl","show","--property=NoNewPrivileges","--value",upgrade.service]).strip()
    require(effective=="yes","relay Native unit must forbid privilege elevation")


def public_info():
    import urllib.request
    descriptor=os.open(BEARER,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(descriptor,"rb") as stream:
        info=os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o400,"signer bearer source differs")
        token=stream.read(257).strip()
    require(32<=len(token)<=256 and all(33<=value<=126 for value in token),"signer bearer credential differs")
    request=urllib.request.Request("http://127.0.0.1:9030/v1/info",headers={"Authorization":"Bearer "+token.decode("ascii")})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request,timeout=5) as response: raw=response.read(4097)
    require(len(raw)<=4096,"signer info exceeds bound")
    value=json.loads(raw)
    require(isinstance(value,dict) and set(value)=={"version","public_key","policy_sha256","commitment","arbitrary_alpha"},"signer info schema differs")
    return value


if __name__=="__main__":
    import sys
    require(sys.argv[1:]==["info"],"only read-only public signer metadata is available")
    print(json.dumps(public_info()))
