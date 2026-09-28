"""v8 seed enrichment: analyst seeds carry their process metadata, so triage can judge them.

Why this matters
----------------
Before v8 an analyst seed's metadata was ``{"seed": "analyst"}``. Every triage gate reads
``finding.metadata``, so on analyst-seeded cases every veto and every benign signal was
inert: the deterministic arm abstained on all of them without having looked at anything.
These tests pin that the seed now says what its own record says -- and nothing more --
and that the one veto v8 adds for seeds fires on the shape it is for, and only there.

Hosts, users and paths are invented; nothing is copied from any dataset.
"""

from __future__ import annotations

from _builders import at, estate, net, proc, telemetry
from ath.environment import build_environment_model
from ath.evaluation import real_cases as real
from ath.evaluation.auth_execution import deterministic_disposition
from ath.hunting import run_hunt
from ath.triage import Disposition, assess_findings


def _implant(device="WS03", user="user03", pid=6100, when=0):
    return proc("updsvc.exe", rf'"C:\Users\{user}\AppData\Local\Temp\updsvc.exe"', "explorer.exe",
                device=device, user=user, path=rf"C:\Users\{user}\AppData\Local\Temp\updsvc.exe",
                pid=pid, ppid=2100, when=at(when))


def _child_of_implant(device="WS03", user="user03", ppid=6100):
    return proc("cmd.exe", "cmd.exe /c whoami", "updsvc.exe", device=device, user=user,
                ppid=ppid, when=at(1), signer="Microsoft Corporation")


def _seed(tel, row):
    case = real.analyst_incident(tel, [row["event_id"]])
    env = build_environment_model(tel)
    (seed,) = case.findings
    return case, seed, env


def test_seed_carries_its_own_process_metadata_under_the_gate_keys() -> None:
    """The keys are the ones triage reads (`parent_process`, `process_name`), plus the
    image path, its class and the self-declared company -- copied, not inferred."""
    implant, child = _implant(), _child_of_implant()
    tel = telemetry(procs=estate() + [implant, child])
    _, seed, _ = _seed(tel, child)
    m = seed.metadata
    assert m["seed"] == real.ANALYST
    assert (m["process_name"], m["parent_process"]) == ("cmd.exe", "updsvc.exe")
    assert m["file_path"] == r"C:\Windows\System32\cmd.exe" and m["path_class"] == "system"
    assert m["signer"] == m["company"] == "Microsoft Corporation"
    # The parent's own record was found (name + PID on the host), so its path is known.
    assert m["parent_file_path"] == implant["file_path"]
    assert m["parent_path_class"] == "user-writable"
    assert m["parent_event_id"] == implant["event_id"]


def test_enrichment_keeps_the_seed_neutral() -> None:
    """The seed invariant: same title, reason and evidence wording for every case. The
    metadata describes the record; it must not smuggle in a verdict."""
    tel = telemetry(procs=estate() + [_implant()])
    _, seed, _ = _seed(tel, tel.processes.iloc[-1].to_dict())
    assert (seed.title, seed.reason) == (real.SEED_TITLE, real.SEED_REASON)
    assert not {"expected_decision", "label", "note", "verdict"} & set(seed.metadata)


def test_rare_user_writable_seed_is_vetoed_and_disposed_malicious() -> None:
    """The holdout shape on a six-host estate: the seed *is* the rare Temp binary, and it
    declares no company -- the second fact that turns rarity into a veto."""
    implant = _implant()
    tel = telemetry(procs=estate() + [implant])
    case, seed, env = _seed(tel, implant)
    assessment = assess_findings([seed], env)[seed.finding_id]
    assert [v.name for v in assessment.vetoes] == ["rare_user_writable_seed_image_corroborated"]
    assert "the seed's own image" in assessment.vetoes[0].reason
    assert deterministic_disposition(case, env) == "malicious"


def test_seed_whose_parent_is_a_rare_user_writable_image_is_vetoed() -> None:
    """The seeded record is an ordinary cmd.exe; what started it is the implant. The
    veto must follow the parent, or seeding one step later hides the binary again."""
    implant, child = _implant(), _child_of_implant()
    tel = telemetry(procs=estate() + [implant, child])
    case, seed, env = _seed(tel, child)
    assessment = assess_findings([seed], env)[seed.finding_id]
    assert "its parent's image" in assessment.vetoes[0].reason
    assert deterministic_disposition(case, env) == "malicious"


def test_common_user_writable_seed_is_not_vetoed() -> None:
    """The per-user sync client runs from AppData on every host: user-writable but not
    rare, so no veto -- the same relative threshold ATH-013 uses."""
    tel = telemetry(procs=estate())
    sync = tel.processes[tel.processes["process_name"] == "SyncClient.exe"].iloc[0].to_dict()
    case, seed, env = _seed(tel, sync)
    assert assess_findings([seed], env)[seed.finding_id].vetoes == ()
    assert deterministic_disposition(case, env) == "abstain"


def test_one_host_slice_cannot_call_anything_rare() -> None:
    """A one-host slice (every holdout-v1 Windows case but one) cannot establish rarity,
    and the veto does not pretend to: the seed stays abstain, not malicious. This is a
    measured limitation of the holdout slices, pinned so it is not mistaken for a pass."""
    implant = _implant(device="WS01", user="user01")
    tel = telemetry(procs=estate(1) + [implant])
    case, seed, env = _seed(tel, implant)
    assert assess_findings([seed], env)[seed.finding_id].vetoes == ()
    assert deterministic_disposition(case, env) == "abstain"


def test_one_host_breadth_is_not_estate_tooling() -> None:
    """Before v8 no seed named a parent, so this never came up. With enrichment, a
    one-host slice made the implant parent "run on 100% of hosts" and earned it the
    affirmative established_tooling signal. Breadth needs something to compare with."""
    implant = _implant(device="WS01", user="user01")
    children = [_child_of_implant(device="WS01", user="user01") for _ in range(6)]
    tel = telemetry(procs=estate(1) + [implant] + children)
    _, seed, env = _seed(tel, children[0])
    signals = assess_findings([seed], env)[seed.finding_id].benign_signals
    assert "established_tooling" not in {s.name for s in signals}


def test_the_seed_veto_does_not_touch_ath013_findings() -> None:
    """Scoped to seeds. On ATH-013's own findings it would fire every time -- including
    the LOW one for a declared publisher's updater -- and turn a graded detection into an
    accusation. There the rule's severity speaks, and triage is left as it was."""
    updater = proc("SyncUpdate.exe", "SyncUpdate.exe", "explorer.exe", device="WS02", user="user02",
                   path=r"C:\Users\user02\AppData\Local\Microsoft\OneDrive\Update\SyncUpdate.exe",
                   signer="Microsoft Corporation")
    tel = telemetry(procs=estate() + [updater])
    (finding,) = [f for f in run_hunt(tel).findings if f.rule_id == "ATH-013"]
    assessment = assess_findings([finding], build_environment_model(tel))[finding.finding_id]
    assert not {v.name for v in assessment.vetoes} & {"rare_user_writable_seed_image", "rare_user_writable_seed_image_corroborated"}
    assert assessment.disposition is not Disposition.LIKELY_MALICIOUS


def test_a_network_seed_gets_no_invented_process_metadata() -> None:
    """A network record describes a socket, not an image; enriching it would invent one."""
    conn = net("updsvc.exe", "203.0.113.9", 443, device="WS03", user="user03", when=at(2))
    tel = telemetry(procs=estate(), nets=[conn])
    _, seed, _ = _seed(tel, conn)
    assert set(seed.metadata) == {"seed"}


# ---- Rarity alone withdraws reassurance; rarity plus a second fact incriminates ----------

def _rare_app(name="notekeeper.exe", signer="NoteKeeper Ltd", folder=r"AppData\Local\NoteKeeper"):
    return proc(name, name, "explorer.exe", device="WS03", user="user03",
                path=rf"C:\Users\user03\{folder}\{name}", signer=signer, pid=6200, ppid=2100, when=at(0))


def test_rarity_alone_is_a_disqualifier_not_a_veto() -> None:
    """A per-user updater part-way through a rollout is rare and user-writable and declares
    its publisher. As a veto that shape made 30 benign OneDrive seeds on DEDALE D01
    'malicious'; rarity alone may only ask for review."""
    app = _rare_app()
    tel = telemetry(procs=estate() + [app])
    case, seed, env = _seed(tel, app)
    assessment = assess_findings([seed], env)[seed.finding_id]
    assert assessment.vetoes == ()
    assert [d.name for d in assessment.disqualifiers] == ["rare_user_writable_seed_image"]
    assert assessment.disposition is Disposition.NEEDS_REVIEW
    assert deterministic_disposition(case, env) == "abstain"


def test_a_rare_system_name_lookalike_is_vetoed_even_with_a_company() -> None:
    """The second fact can be the name: a binary called like a Windows system binary in a
    user-writable folder is ATH-013's HIGH shape, and a company string it states about
    itself does not answer that."""
    app = _rare_app(name="scvhost.exe", signer="Example Corp OS")
    tel = telemetry(procs=estate() + [app])
    case, seed, env = _seed(tel, app)
    [veto] = assess_findings([seed], env)[seed.finding_id].vetoes
    assert veto.name == "rare_user_writable_seed_image_corroborated" and "svchost.exe" in veto.reason
    assert deterministic_disposition(case, env) == "malicious"


def test_a_placeholder_company_on_a_rare_seed_is_no_company() -> None:
    """'-' is what Sysmon writes for an image with no version info; it must corroborate
    rarity as 'no company', not count as a publisher."""
    app = _rare_app(signer="-")
    tel = telemetry(procs=estate() + [app])
    case, seed, env = _seed(tel, app)
    assert seed.metadata["company"] == ""
    assert deterministic_disposition(case, env) == "malicious"


def test_parent_company_is_read_from_the_parent_images_own_rows() -> None:
    """The seed records its parent's path, not its company: the veto reads the parent
    image's rows, so a company-bearing rare parent only asks for review."""
    parent = _rare_app()
    child = proc("cmd.exe", "cmd.exe /c ver", "notekeeper.exe", device="WS03", user="user03",
                 ppid=6200, when=at(1), signer="Microsoft Corporation")
    tel = telemetry(procs=estate() + [parent, child])
    case, seed, env = _seed(tel, child)
    assessment = assess_findings([seed], env)[seed.finding_id]
    assert assessment.vetoes == () and "its parent's image" in assessment.disqualifiers[0].reason
    assert deterministic_disposition(case, env) == "abstain"


def test_established_tooling_counts_process_hosts_not_logon_only_hosts() -> None:
    """One host with process telemetry plus one that only logged on is still a one-host
    process view: 'runs on 100% of hosts' there says nothing, and the logon-only host
    must neither satisfy the minimum nor sit in the reach denominator."""
    from _builders import logon

    implant = _implant(device="WS01", user="user01")
    children = [_child_of_implant(device="WS01", user="user01") for _ in range(6)]
    tel = telemetry(procs=estate(1) + [implant] + children,
                    logons=[logon("user09", "WS09", logon_type=2, when=at(0))])
    _, seed, env = _seed(tel, children[0])
    assert len(env.hosts) == 2 and env.process_hosts == 1
    signals = assess_findings([seed], env)[seed.finding_id].benign_signals
    assert "established_tooling" not in {s.name for s in signals}


def test_office_parent_veto_needs_its_premise_an_interpreter_child() -> None:
    """The veto says an office application started a script interpreter. Since seeds
    carry their parent, an office suite's own launcher starting its main binary would
    otherwise be called malicious on benign days. A known non-interpreter child must
    not trip it; an interpreter child still must."""
    suite = proc("docsuite.bin", "docsuite.bin --view report.odt", "soffice.exe", device="WS01", when=at(1))
    shell = proc("powershell.exe", "powershell.exe -nop", "winword.exe", device="WS01", when=at(2))
    tel = telemetry(procs=estate() + [suite, shell])
    reasons = {}
    for row in (suite, shell):
        _, seed, env = _seed(tel, row)
        assessment = assess_findings([seed], env)[seed.finding_id]
        reasons[row["process_name"]] = [v.reason for v in assessment.vetoes if v.name == "office_application_parent"]
    assert reasons["docsuite.bin"] == []
    assert reasons["powershell.exe"] and "winword.exe" in reasons["powershell.exe"][0]
