"""v8 detections: ATH-013, ATH-014, ATH-015, the path classifier, and the identity fix.

Why these tests exist
---------------------
On the holdout-v1 Windows cases the deterministic pipeline raised nothing, because no
rule covered what the attack did: a rare binary run from a user's Temp folder, a
credential store read from a command line, a Run key written with reg.exe. Each rule
below gets a positive test (it catches the shape) and benign look-alikes (it does not
catch the things that merely resemble it) -- a rule written after seeing one attack is
most likely to fail by catching everything that looks a little like that attack.

Every host, user, path and value here is invented. Nothing is copied from DEDALE, the
holdout bundle, or any other dataset.
"""

from __future__ import annotations

import dataclasses

import pandas as pd
import pytest

from _builders import at, estate, proc, telemetry
from ath.environment import build_environment_model
from ath.environment.model import image_path_prevalence
from ath.hunting import HuntConfig
from ath.hunting.base import get_detector
from ath.hunting.finding import Severity
from ath.hunting.path_class import (
    OTHER,
    PROGRAM_FILES,
    SYSTEM,
    USER_WRITABLE,
    classify_path,
    profile_neutral_path,
)
from ath.hunting.rules.credential_rules import _procedures
from ath.hunting.rules.image_rules import edit_distance, lookalike_of
from ath.hunting.rules.persistence_rules import _describe
from ath.mitre.mapper import map_finding
from ath.schema import SIG_INVALID, SIG_UNKNOWN, SIG_UNSIGNED, SIG_VALID


def _run(rule_id: str, rows, config: HuntConfig | None = None):
    return get_detector(rule_id, config).run(telemetry(procs=rows))


def _techniques(finding) -> set[str]:
    return {m.technique_id for m in map_finding(finding)}


# ======================================================================================
# The path classifier
# ======================================================================================


@pytest.mark.parametrize("path,expected", [
    (r"C:\Users\user03\AppData\Local\Temp\updsvc.exe", USER_WRITABLE),
    (r"C:\Users\user03\AppData\Roaming\Example\x.exe", USER_WRITABLE),
    (r"C:\Users\user03\Downloads\tool.exe", USER_WRITABLE),
    (r"C:\Users\Public\x.exe", USER_WRITABLE),
    (r"C:\ProgramData\Example\x.exe", USER_WRITABLE),
    (r"C:\Windows\Temp\x.exe", USER_WRITABLE),     # precedence: Temp beats \Windows\
    (r"\??\C:\Windows\system32\conhost.exe", SYSTEM),  # NT prefix stripped
    (r"C:\Windows\System32\svchost.exe", SYSTEM),
    (r'"C:\Program Files (x86)\Example\app.exe"', PROGRAM_FILES),
    (r"C:/Program Files/Example/app.exe", PROGRAM_FILES),
    (r"C:\Users\user03\Desktop\x.exe", OTHER),     # declared under-reach
    (r"D:\Tools\x.exe", OTHER),
    ("", OTHER),
    (r"C:\TempData\x.exe", OTHER),                 # a whole directory name, not a prefix
])
def test_classify_path(path, expected) -> None:
    """The one classifier three layers share; C:\\Windows\\Temp must not borrow the
    operating system's standing, and an empty path is a class, not an error."""
    assert classify_path(path) == expected


def test_profile_neutral_path_makes_per_user_installs_one_path() -> None:
    """Without this every per-user install is unique to its host: on the synthetic
    estate five users' Teams read as five rare binaries."""
    a = profile_neutral_path(r"C:\Users\alpha\AppData\Local\ExampleSync\SyncClient.exe")
    b = profile_neutral_path(r"c:\users\BETA\appdata\local\examplesync\syncclient.exe")
    assert a == b == r"c:\users\*\appdata\local\examplesync\syncclient.exe"
    assert profile_neutral_path(r"C:\Users\Public\x.exe") == r"c:\users\public\x.exe"


# ======================================================================================
# ATH-013
# ======================================================================================


def _implant(name="updsvc.exe", device="WS03", user="user03", folder=r"AppData\Local\Temp",
             signer="", parent="explorer.exe", ppid=2100, pid=6100, guid="", parent_guid=""):
    return proc(name, f'"C:\\Users\\{user}\\{folder}\\{name}"', parent, device=device, user=user,
                path=f"C:\\Users\\{user}\\{folder}\\{name}", signer=signer, pid=pid, ppid=ppid,
                when=at(0), guid=guid, parent_guid=parent_guid)


def test_ath013_fires_on_a_rare_user_writable_binary_with_its_parent_and_children() -> None:
    """The holdout shape: a binary with no version info in a user's Temp, launched by
    explorer.exe on one of six hosts, then starting shells. The finding must cite the
    image row *and* the parent's own process-create row, and count the children."""
    shell = proc("explorer.exe", r"C:\Windows\Explorer.EXE", "userinit.exe", device="WS03",
                 user="user03", path=r"C:\Windows\explorer.exe", pid=2100, when=at(-5))
    implant = _implant()
    children = [proc("cmd.exe", f"cmd.exe /c whoami {i}", "updsvc.exe", device="WS03",
                     user="user03", ppid=6100, when=at(1 + i)) for i in range(3)]
    findings = _run("ATH-013", estate() + [shell, implant] + children)

    assert len(findings) == 1
    f = findings[0]
    assert f.severity is Severity.MEDIUM          # no look-alike, no declared publisher
    assert implant["event_id"] in f.event_ids     # the image row itself
    assert shell["event_id"] in f.event_ids       # the parent's own record is evidence
    assert f.metadata["parent_event_id"] == shell["event_id"]
    assert f.metadata["child_process_count"] == 3
    assert f.metadata["hosts_with_path"] == 1 and f.metadata["host_count"] == 6
    assert "T1204.002" in _techniques(f)          # launched by the user shell
    assert "T1036.005" not in _techniques(f)      # updsvc is not near any system name


def test_ath013_prefers_instance_identity_over_pid_for_parent_and_children() -> None:
    """PIDs are reused; GUIDs are not. A same-PID explorer on the host that is *not*
    the parent must not be cited when the GUID names the real one."""
    decoy = proc("explorer.exe", r"C:\Windows\Explorer.EXE", "userinit.exe", device="WS03",
                 user="user03", path=r"C:\Windows\explorer.exe", pid=2100, when=at(-1),
                 guid="sysmon:decoy")
    real = proc("explorer.exe", r"C:\Windows\Explorer.EXE", "userinit.exe", device="WS03",
                user="user03", path=r"C:\Windows\explorer.exe", pid=2200, when=at(-9),
                guid="sysmon:real")
    implant = _implant(guid="sysmon:implant", parent_guid="sysmon:real")
    child = proc("cmd.exe", "cmd.exe /c ver", "updsvc.exe", device="WS03", user="user03",
                 ppid=9999, when=at(2), parent_guid="sysmon:implant")
    (f,) = _run("ATH-013", estate() + [decoy, real, implant, child])
    assert real["event_id"] in f.event_ids and decoy["event_id"] not in f.event_ids
    assert f.metadata["child_process_count"] == 1


@pytest.mark.parametrize("name,folder,target,distance", [
    ("scvhost.exe", r"AppData\Roaming\Example", "svchost.exe", 1),  # one transposition
    ("svchost.exe", r"AppData\Local\Temp", "svchost.exe", 0),
    ("lsas.exe", r"AppData\Local\Temp", "lsass.exe", 1),
    ("expl0rer.exe", r"Downloads", "explorer.exe", 1),
])
def test_ath013_system_name_lookalike_raises_to_high(name, folder, target, distance) -> None:
    """Imitating a system binary is itself the evidence (T1036.005): the real one never
    runs from a user-writable path. A Microsoft company string must not lower it --
    the string is the binary's own claim."""
    (f,) = _run("ATH-013", estate() + [_implant(name=name, folder=folder, signer="Microsoft Corporation")])
    assert f.severity is Severity.HIGH
    assert (f.metadata["lookalike_of"], f.metadata["lookalike_distance"]) == (target, distance)
    assert "T1036.005" in _techniques(f)


def test_lookalike_distance_is_scaled_for_short_names() -> None:
    """Two edits to a five-letter name leave three letters: `less` (every per-user Git
    install ships it) is two edits from `lsass` and must not be read as imitating it."""
    assert edit_distance("less", "lsass") == 2
    assert lookalike_of("less.exe") is None
    assert lookalike_of("lsasss.exe") == ("lsass.exe", 1)
    assert lookalike_of("svcmon.exe") is None     # three edits from svchost


# -- benign look-alikes ----------------------------------------------------------------


def test_lookalike_per_user_updater_on_many_hosts_is_silent() -> None:
    """An OneDrive/Teams-like updater under each user's own AppData on five of six
    hosts: user-writable, but part of how this estate runs. Counted profile-neutrally,
    it is one path on 5/6 hosts -- not rare."""
    rows = estate() + [
        _implant(name="SyncUpdate.exe", device=f"WS{i:02d}", user=f"user{i:02d}",
                 folder=r"AppData\Local\ExampleSync\Update", signer="Microsoft Corporation",
                 parent="SyncClient.exe")
        for i in range(1, 6)
    ]
    assert _run("ATH-013", rows) == []


def test_lookalike_per_user_dev_tool_fires_low_never_suppressed() -> None:
    """A VS Code-style per-user install on one developer's machine: rare and
    user-writable, so it fires -- but at LOW, because the self-declared publisher is on
    the declared per-user list. Lowered, cited, never dropped."""
    (f,) = _run("ATH-013", estate() + [
        _implant(name="Code.exe", folder=r"AppData\Local\Programs\Example Code",
                 signer="Microsoft Corporation")])
    assert f.severity is Severity.LOW
    assert f.metadata["declared_publisher"] is True
    assert "not verified" in f.reason


def test_lookalike_rare_portable_tool_with_company_string() -> None:
    """A portable tool from Downloads on one host. A listed publisher lowers it to LOW;
    an unlisted company string is just a claim and stays MEDIUM. Neither is HIGH."""
    listed = _run("ATH-013", estate() + [_implant(
        name="procviewer64.exe", folder="Downloads", signer="Sysinternals - www.sysinternals.com")])
    unlisted = _run("ATH-013", estate() + [_implant(
        name="netprobe.exe", folder="Downloads", signer="Example Network Tools")])
    assert [f.severity for f in listed] == [Severity.LOW]
    assert [f.severity for f in unlisted] == [Severity.MEDIUM]


def test_lookalike_user_writable_binary_on_most_hosts_is_silent() -> None:
    """The relative threshold's reason to exist: the same user-writable binary on most
    hosts must not fire, whatever its name -- a named rule list would have to know it."""
    rows = estate() + [
        _implant(name="agentupd.exe", device=f"WS{i:02d}", user=f"user{i:02d}", folder="AppData\\Local\\Temp")
        for i in range(1, 5)   # 4 of 6 hosts
    ]
    assert _run("ATH-013", rows) == []


@pytest.mark.parametrize("hosts_with_binary,fires", [(1, True), (2, True), (3, False), (5, False)])
def test_ath013_threshold_is_relative_to_the_median(hosts_with_binary, fires) -> None:
    """Six hosts, median path share 100%: a binary fires only below half of that (the
    default ratio 0.5), so 1/6 and 2/6 fire and 3/6 (exactly half) does not."""
    rows = estate() + [
        _implant(device=f"WS{i:02d}", user=f"user{i:02d}") for i in range(1, hosts_with_binary + 1)
    ]
    assert bool(_run("ATH-013", rows)) is fires


def test_ath013_same_share_same_verdict_at_any_estate_size() -> None:
    """Scale invariance: 2 of 12 hosts is judged exactly as 1 of 6. An absolute host
    count (">= 3 hosts is common") would call both rare on a big estate and nothing
    rare on a small one -- the ATH-006 mistake this project has made once already."""
    small = _run("ATH-013", estate(6) + [_implant(device="WS01", user="user01")])
    big = _run("ATH-013", estate(12) + [
        _implant(device=f"WS{i:02d}", user=f"user{i:02d}") for i in (1, 2)])
    assert len(small) == 1 and len(big) == 2     # one finding per host the path ran on
    assert {f.metadata["host_fraction"] for f in small} == {round(1 / 6, 4)}
    assert {f.metadata["host_fraction"] for f in big} == {round(2 / 12, 4)}


def test_ath013_literal_below_median_fires_on_nearly_everything() -> None:
    """Why the default is 0.5, not the literal 1.0: with a 100% median, 1.0 calls a
    binary on 5 of 6 hosts rare. On benign DEDALE days that reading fired 58 times
    (scripts/rule_fp_report.py); this pins the mechanism with invented rows."""
    rows = estate() + [
        _implant(device=f"WS{i:02d}", user=f"user{i:02d}") for i in range(1, 6)]
    literal = dataclasses.replace(HuntConfig(), rare_image_median_ratio=1.0)
    assert len(_run("ATH-013", rows, literal)) == 5
    assert _run("ATH-013", rows) == []


def test_ath013_is_silent_where_rarity_is_unmeasurable() -> None:
    """One host: every path is on 100% of the estate, so nothing is rarer than anything.
    The rule says nothing, and ImagePathPrevalence says why rather than 'nothing rare'."""
    rows = estate(1) + [_implant(device="WS01", user="user01", name="scvhost.exe")]
    assert _run("ATH-013", rows) == []
    assert image_path_prevalence(telemetry(procs=rows).processes).measurable is False


def test_ath013_rarity_comes_from_behaviour_not_names() -> None:
    """Rename every host and user: the verdict must not move, because rarity is
    counted, not read off a naming convention."""
    base = estate() + [_implant()]
    renamed = [{**r, "device": "N-" + r["device"][::-1], "user": "u-" + r["user"][::-1]} for r in base]
    assert len(_run("ATH-013", base)) == len(_run("ATH-013", renamed)) == 1


def test_ath013_rows_in_system_or_program_files_never_fire() -> None:
    """Rarity alone is not the rule: a one-host tool in System32 or Program Files is how
    administration looks, and must stay silent however rare."""
    rows = estate() + [
        proc("rareadmin.exe", "rareadmin.exe", "cmd.exe", device="WS02", path=r"C:\Windows\System32\rareadmin.exe"),
        proc("vendor.exe", "vendor.exe", "services.exe", device="WS02", path=r"C:\Program Files\Vendor\vendor.exe"),
    ]
    assert _run("ATH-013", rows) == []


# ======================================================================================
# ATH-014
# ======================================================================================


def test_ath014_samba_hash_dump_over_ssh_is_one_finding_citing_wrapper_and_child() -> None:
    """`cmd /c "ssh ... pdbedit -L --pwd-nt-hash"` and the ssh it starts are one act. One
    finding, both records cited, mapped to T1003 -- not to a Windows SAM sub-technique
    it is not."""
    wrapper = proc("cmd.exe", 'cmd.exe /c "ssh root@files01 "pdbedit -L --pwd-nt-hash""', "updsvc.exe")
    child = proc("ssh.exe", 'ssh  root@files01 "pdbedit -L --pwd-nt-hash"', "cmd.exe",
                 path=r"C:\Windows\System32\OpenSSH\ssh.exe", when=at(0, 1))
    (f,) = _run("ATH-014", [wrapper, child])
    assert set(f.event_ids) == {wrapper["event_id"], child["event_id"]}
    assert f.metadata["procedures"] == ["samba_nt_hash_dump"]
    assert _techniques(f) == {"T1003"}
    assert f.severity is Severity.HIGH


@pytest.mark.parametrize("command,technique,severity", [
    (r"reg.exe save HKLM\SAM C:\Users\Public\s.hiv /y", "T1003.002", Severity.HIGH),
    (r'reg save "HKLM\SECURITY" sec.hiv', "T1003.004", Severity.HIGH),
    (r"reg.exe save hkey_local_machine\sam s.hiv", "T1003.002", Severity.HIGH),
    (r'ntdsutil.exe "ac i ntds" "ifm" "create full C:\ProgramData\x" q q', "T1003.003", Severity.CRITICAL),
    (r"esentutl.exe /y /vss C:\Windows\NTDS\ntds.dit /d C:\ProgramData\n.dit", "T1003.003", Severity.CRITICAL),
    (r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 640 C:\ProgramData\m.bin full", "T1003.001", Severity.HIGH),
    (r"procdump64.exe -accepteula -ma lsass.exe out.dmp", "T1003.001", Severity.HIGH),
])
def test_ath014_generic_procedures_map_to_their_sub_technique(command, technique, severity) -> None:
    """Each store maps to the sub-technique that names it; NTDS is domain-wide, so it
    alone is CRITICAL."""
    (f,) = _run("ATH-014", [proc("x.exe", command, "cmd.exe")])
    assert technique in _techniques(f)
    assert f.severity is severity


def test_ath014_shadow_copy_then_store_copy_is_the_pair_not_either_half() -> None:
    """A shadow copy alone is what backup software does all day; the detection is the
    shadow copy *followed* by a credential store copy on the same host, in window."""
    create = proc("vssadmin.exe", "vssadmin.exe create shadow /for=C:", "cmd.exe", when=at(0))
    copy = proc("cmd.exe", r"cmd.exe /c copy C:\Windows\NTDS\ntds.dit C:\ProgramData\n.dit", "cmd.exe", when=at(10))
    (f,) = _run("ATH-014", [create, copy])
    assert set(f.event_ids) == {create["event_id"], copy["event_id"]}
    assert _run("ATH-014", [create]) == []
    too_late = {**copy, "timestamp": at(90), "event_id": copy["event_id"] + "-late"}
    assert _run("ATH-014", [create, too_late]) == []


@pytest.mark.parametrize("command", [
    r"reg.exe save HKCU\Software\Example C:\backup\ex.hiv",   # a user hive
    r"reg.exe query HKLM\SAM\SAM\Domains",                    # reading, not saving
    'ssh admin@files01 "pdbedit -L -v"',                      # listing without hashes
    "vssadmin.exe list shadows",
    r"procdump64.exe -ma notepad.exe C:\dumps\n.dmp",        # procdump, not LSASS
    r"esentutl.exe /y C:\data\app.edb /d C:\backup\app.edb",  # esentutl, not NTDS
])
def test_ath014_benign_lookalikes_are_silent(command) -> None:
    """The utilities are ordinary; the credential store is the signal."""
    assert _run("ATH-014", [proc("x.exe", command, "cmd.exe")]) == []


# ======================================================================================
# ATH-015
# ======================================================================================

_RUN = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"


def test_ath015_run_key_pointing_into_temp_is_high_and_cites_wrapper_and_reg() -> None:
    target = r"C:\Users\user03\AppData\Local\Temp\updsvc.exe"
    wrapper = proc("cmd.exe", f'cmd.exe /c "reg add "{_RUN}" /v ExampleValue /t REG_SZ /d {target} /f"', "updsvc.exe")
    reg = proc("reg.exe", f'reg  add "{_RUN}" /v ExampleValue /t REG_SZ /d {target} /f', "cmd.exe", when=at(0, 1))
    (f,) = _run("ATH-015", [wrapper, reg])
    assert f.severity is Severity.HIGH
    assert set(f.event_ids) == {wrapper["event_id"], reg["event_id"]}
    assert f.metadata["value_names"] == ["ExampleValue"]
    assert f.metadata["targets"] == [target]
    assert _techniques(f) == {"T1547.001"}
    assert "Registry events are not ingested" in f.reason


def test_ath015_run_key_delete_is_medium() -> None:
    """Removal is the same key touched again: cleanup by an operator or an uninstaller.
    It is reported, not escalated."""
    (f,) = _run("ATH-015", [proc("reg.exe", f'reg delete "{_RUN}" /v "ExampleValue" /f', "cmd.exe")])
    assert f.severity is Severity.MEDIUM and f.metadata["actions"] == ["delete"]


@pytest.mark.parametrize("action", [
    r'"C:\Users\user03\AppData\Roaming\Example\run.exe"',
    r"%TEMP%\run.exe",
    r'"\"C:\ProgramData\Example\run.exe\" --quiet"',
])
def test_ath015_scheduled_task_from_user_writable_path(action) -> None:
    (f,) = _run("ATH-015", [proc("schtasks.exe", f"schtasks.exe /create /tn Example /sc onlogon /tr {action} /f", "cmd.exe")])
    assert f.severity is Severity.HIGH
    assert _techniques(f) == {"T1053.005"}


@pytest.mark.parametrize("command", [
    r'reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU" /v a /d notepad /f',
    rf'reg add "{_RUN}\Sub" /v a /d x /f',                     # the key must *end* at Run
    rf'reg query "{_RUN}"',
    r'reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesX" /v a /d x',
    r"schtasks.exe /create /tn Defrag /sc weekly /tr C:\Windows\System32\defrag.exe /f",
    r'schtasks.exe /create /tn V /tr "C:\Program Files\Vendor\update.exe" /sc daily',
    "schtasks.exe /query /fo LIST",
])
def test_ath015_benign_lookalikes_are_silent(command) -> None:
    assert _run("ATH-015", [proc("x.exe", command, "cmd.exe")]) == []


# ======================================================================================
# identity_conflict: "unknown" is not a verdict
# ======================================================================================


def _env(statuses_and_signers):
    rows = [
        proc("cmd.exe", "cmd.exe", "explorer.exe", device=f"WS{i:02d}", signer=signer,
             signature_status=status)
        for i, (status, signer) in enumerate(statuses_and_signers, start=1)
    ]
    return build_environment_model(telemetry(procs=rows))


def test_unknown_signature_status_is_not_an_identity_conflict() -> None:
    """Winlogbeat and Elastic loaders set `unknown` on every row. Read as 'not validly
    signed', it made identity_conflict('cmd.exe') fire on every real Windows corpus --
    a veto that fires on everything says nothing."""
    assert _env([(SIG_UNKNOWN, "Microsoft Corporation")] * 3).identity_conflict("cmd.exe") is None
    assert _env([(SIG_VALID, "Microsoft Corporation"), (SIG_UNKNOWN, "Microsoft Corporation")]).identity_conflict("cmd.exe") is None


@pytest.mark.parametrize("contrary", [SIG_UNSIGNED, SIG_INVALID])
def test_a_real_contrary_verdict_is_still_a_conflict(contrary) -> None:
    """The fix narrows the check to actual verdicts; it must not blind it."""
    env = _env([(SIG_VALID, "Microsoft Corporation"), (contrary, "Microsoft Corporation")])
    assert env.identity_conflict("cmd.exe") is not None


# ======================================================================================
# One path classifier, one company reading
# ======================================================================================


@pytest.mark.parametrize("path,expected", [
    (r"\\?\C:\Windows\System32\cmd.exe", SYSTEM),
    (r"\\?\C:\Program Files\Example\app.exe", PROGRAM_FILES),
    (r"\Device\HarddiskVolume3\Windows\System32\cmd.exe", SYSTEM),
    (r"\Device\HarddiskVolume3\Users\user03\AppData\Local\Temp\x.exe", USER_WRITABLE),
    (r"\\?\GLOBALROOT\Device\HarddiskVolume2\Program Files\Example\app.exe", PROGRAM_FILES),
    (r"C:\Tools\Windows\helper.exe", OTHER),           # "Windows" below the root is a folder
    (r"C:\Windows\Program Files\helper.exe", SYSTEM),  # "Program Files" below the root too
    (r"C:\Vendor\Program Files\helper.exe", OTHER),
    (r"Windows\System32\cmd.exe", SYSTEM),             # a relative path starts at a root
])
def test_classify_path_strips_nt_and_device_prefixes_and_anchors_at_the_root(path, expected) -> None:
    """The same file recorded with a \\\\?\\ or \\Device\\HarddiskVolumeN prefix must get the
    class it has without one, and a folder merely *named* Windows must not lend an image the
    operating system's standing: ATH-013, ATH-015 and the model all read this class."""
    assert classify_path(path) == expected


def test_the_agent_layer_shows_the_model_the_rules_classifier() -> None:
    """Two copies of the classifier disagreed on NT-prefixed and nested paths, so the model
    and ATH-013 could describe one image two ways. The agent module is now a re-export,
    keeping only its contract that a missing path has no class."""
    from ath.agent import path_class as agent_path_class
    from ath.hunting import path_class as hunting_path_class

    assert agent_path_class.path_class is hunting_path_class.path_class
    for missing in (None, "", "   ", "nan", "None", "<NA>", float("nan")):
        assert agent_path_class.path_class(missing) == ""
        assert classify_path(missing) == OTHER
    for path in (r"\??\C:\Windows\system32\conhost.exe", r"C:\x\Windows\y.exe", r"\\?\C:\Program Files\x.exe"):
        assert agent_path_class.path_class(path) == classify_path(path)


def test_profile_neutral_path_folds_device_prefixed_profiles() -> None:
    """Prevalence is counted on this key; a device-prefixed per-user path left unfolded
    would count one install on many hosts as many one-host images."""
    a = profile_neutral_path(r"\Device\HarddiskVolume3\Users\alpha\AppData\Local\Sync\sync.exe")
    b = profile_neutral_path(r"\Device\HarddiskVolume3\Users\beta\AppData\Local\Sync\sync.exe")
    assert a == b == r"\users\*\appdata\local\sync\sync.exe"


@pytest.mark.parametrize("value,expected", [
    ("Example Corp", "Example Corp"), ("  Example Corp  ", "Example Corp"),
    ("-", ""), ("?", ""), ("nan", ""), ("NaN", ""), ("None", ""), ("<NA>", ""), ("", ""), ("   ", ""),
    (None, ""), (float("nan"), ""),
])
def test_normalise_company_reads_placeholders_as_no_company(value, expected) -> None:
    """Sysmon writes '-' for an image with no version info and pandas round-trips a missing
    cell as 'nan'; read raw, either made a company-less implant look like it declared a
    publisher. The guard, ATH-013 and the seed enrichment share this one reading."""
    from ath.hunting.company import normalise_company

    assert normalise_company(value) == expected


def test_ath013_grades_a_placeholder_company_as_no_company() -> None:
    """ATH-013's MEDIUM grade says "no version-info company at all"; a '-' must get that
    wording rather than being quoted back as a company."""
    rows = [*estate(), _implant(name="notetool.exe", signer="-")]
    (finding,) = _run("ATH-013", rows)
    assert finding.metadata["company"] == "" and "no version-info company" in finding.reason


# ======================================================================================
# Review fixes: ATH-014 precision, ATH-015 reach, ATH-013 look-alike distance
# ======================================================================================

@pytest.mark.parametrize("command,expected", [
    (r"reg save HKLM\SYSTEM\CurrentControlSet\Services\ExampleSvc svc.hiv", []),
    (r"reg save HKLM\SYSTEM sys.hiv", ["system_hive_saved"]),
    (r'reg save "HKLM\SYSTEM" sys.hiv', ["system_hive_saved"]),
    (r"reg save hklm\sam\sam\domains\account a.hiv", ["sam_hive_saved"]),
    (r"reg export HKLM\SAM sam.reg", ["sam_hive_saved"]),
    (r"reg export HKLM\SECURITY sec.reg", ["security_hive_saved"]),
    (r"esentutl /g C:\Windows\NTDS\ntds.dit", []),
    (r"esentutl /p C:\Windows\NTDS\ntds.dit", []),
    (r"esentutl /mh C:\Windows\NTDS\ntds.dit", []),
    (r"esentutl.exe /y /vss C:\Windows\NTDS\ntds.dit /d C:\stage\n.dit", ["esentutl_ntds_copy"]),
    (r"esentutl.exe /y /vss C:\Windows\System32\config\SAM /d C:\stage\s", ["sam_hive_saved"]),
    (r"rundll32 comsvcs.dll,#+0000^24 700 C:\stage\m.dmp full", ["comsvcs_minidump"]),
    (r"rundll32 comsvcs.dll #0024 700 C:\stage\m.dmp full", ["comsvcs_minidump"]),
    (r"rundll32 comsvcs.dll MiniDumpW 700 C:\stage\m.dmp full", ["comsvcs_minidump"]),
    (r"rundll32 comsvcs.dll #240 700 x", []),
    ("pdbedit -Lw", ["samba_nt_hash_dump"]),
    ("pdbedit -L -v", []),
])
def test_ath014_patterns_follow_what_each_utility_actually_does(command, expected) -> None:
    """Each pattern encodes the procedure, not a string that happens to co-occur: a SYSTEM
    *subkey* save is service configuration, esentutl reads credentials out only when it
    copies (/y, /vss), the comsvcs export is reachable by padded or obfuscated ordinal and
    by its W name, and pdbedit's hash flag is -w whether written alone or combined."""
    assert _procedures(command) == expected


def _cred(command, *, minute=0, user="admin9", device="SRV-07"):
    return proc("reg.exe", command, "cmd.exe", device=device, user=user, when=at(minute))


def test_ath014_a_system_hive_save_alone_is_medium_and_high_beside_a_sam_save() -> None:
    """The SYSTEM hive holds the boot key, which decrypts nothing on its own and is also
    what configuration backups export; with SAM or SECURITY saved on the host within the
    pairing window it is the other half of a credential dump."""
    (alone,) = _run("ATH-014", [_cred(r"reg save HKLM\SYSTEM C:\stage\sys.hiv")])
    assert alone.severity is Severity.MEDIUM and "Only the SYSTEM hive" in alone.reason
    paired = _run("ATH-014", [_cred(r"reg save HKLM\SYSTEM C:\stage\sys.hiv"),
                              _cred(r"reg save HKLM\SAM C:\stage\sam.hiv", minute=3, user="other7")])
    assert {f.severity for f in paired} == {Severity.HIGH}
    late = _run("ATH-014", [_cred(r"reg save HKLM\SYSTEM C:\stage\sys.hiv"),
                            _cred(r"reg save HKLM\SAM C:\stage\sam.hiv", minute=180, user="other7")])
    assert sorted(f.severity.value for f in late) == sorted([Severity.MEDIUM.value, Severity.HIGH.value])


@pytest.mark.parametrize("command,target,target_class", [
    (r"schtasks -create -tn T -tr C:\Users\Public\x.exe -sc onlogon", r"C:\Users\Public\x.exe", USER_WRITABLE),
    (r'reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run\" /v X /d C:\Users\Public\x.exe',
     r"C:\Users\Public\x.exe", USER_WRITABLE),
    (r"reg add HKU\S-1-5-21-100-200-300-1001\Software\Microsoft\Windows\CurrentVersion\Run /v X "
     r"/d C:\ProgramData\x.exe", r"C:\ProgramData\x.exe", USER_WRITABLE),
    (r'reg add "HKEY_USERS\S-1-5-21-9\Software\Microsoft\Windows\CurrentVersion\RunOnce" /v X /d x.exe',
     "x.exe", OTHER),
    (r'reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" /v X /d '
     r"C:\Users\Public\x.exe", r"C:\Users\Public\x.exe", USER_WRITABLE),
    (r'reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v X /d '
     r'"rundll32.exe C:\Users\user5\AppData\Local\x.dll,Start"', r"C:\Users\user5\AppData\Local\x.dll",
     USER_WRITABLE),
    (r'schtasks /create /tn T /tr "mshta.exe %APPDATA%\u.hta" /sc onlogon', r"%APPDATA%\u.hta", USER_WRITABLE),
    (r'schtasks /create /tn T /tr "regsvr32 /s /i:x C:\Users\Public\s.dll" /sc onlogon',
     r"C:\Users\Public\s.dll", USER_WRITABLE),
    (r'reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v X /d "powershell.exe -enc AAAA"',
     "powershell.exe", OTHER),
])
def test_ath015_reads_every_run_key_spelling_and_classifies_the_payload(command, target, target_class) -> None:
    """A Run value or task that starts rundll32/regsvr32/mshta/an interpreter runs whatever
    its argument names; classifying the launcher (System32) would call a DLL in AppData a
    system autorun. The hive may be a loaded user hive, the key a policy Run key, the
    switches dashed, and the key may end in a backslash -- all the same persistence."""
    change = _describe(pd.Series({"command_line": command}))
    assert change is not None
    assert (change["target"], change["target_class"]) == (target, target_class)


def test_ath015_a_run_value_launching_a_user_writable_dll_through_rundll32_is_high() -> None:
    """The launcher lives in System32; the DLL it loads does not. That is a user-writable
    autorun, graded as one."""
    row = proc("reg.exe", r'reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Sync /d '
                          r'"rundll32.exe C:\Users\user5\AppData\Roaming\sync.dll,Start" /f',
               "cmd.exe", device="WS05", user="user5", when=at(0))
    (finding,) = _run("ATH-015", [row])
    assert finding.severity is Severity.HIGH and finding.metadata["launchers"] == ["rundll32.exe"]


@pytest.mark.parametrize("name,expected", [
    ("scvhost.exe", ("svchost.exe", 1)),      # a transposition is one edit
    ("svhost.exe", ("svchost.exe", 1)),
    ("taskhost.exe", ("taskhostw.exe", 1)),
    ("rundll.exe", ("rundll32.exe", 2)),      # eight letters allow two edits
    ("services.exe", ("services.exe", 0)),    # the exact name in the wrong folder still counts
    ("vshost.exe", None),                     # two edits from a seven-letter name: one allowed
    ("cmdhost.exe", None),
    ("devhost.exe", None),
    ("less.exe", None),
])
def test_lookalike_distance_scales_with_the_system_names_length(name, expected) -> None:
    """One edit per four letters of the system name (at least one): a short name loses its
    identity to fewer edits than a long one, and a swap of two letters -- the classic
    look-alike -- is a single edit, not two."""
    assert lookalike_of(name) == expected
