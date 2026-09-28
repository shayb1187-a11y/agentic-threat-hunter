"""Guard v2 (operational-v8): withhold a benign when the retrieved ancestry carries a risk fact.

Why each test matters:

* The holdout-v1 replay showed a model clearing a child of a user-folder, company-less,
  single-host implant as benign after it had *retrieved* the parent: v1's "parent was
  retrieved" rule let it through. v2 must withhold that.
* Legitimate per-user software (updaters, dev tools) also runs from user-writable folders.
  If v2 withheld every such benign it would buy safety with blanket abstention; the
  look-alike tests pin that a company-bearing, common image passes.
* Rarity must be relative and must not be invented: on a one-host slice every image is
  "1 of 1", which says nothing, so rarity is reported as not measurable.
* v1 withheld every benign whose parent started before the capture (no probe can retrieve
  it). v2 relaxes exactly that -- an unmatched parent identity, on a seed the run walked with
  process_tree -- and nothing else: a pid it cannot resolve, a pid nothing holds, a missing
  pid and a parent seen only as a network row all still withhold, each with its reason.
"""

from __future__ import annotations

from _builders import at, proc, telemetry
from ath.agent.benign_guard import (
    GUARD_V2_VERSION,
    benign_guard_v2_decision,
    seed_ancestry,
)
from ath.environment import build_environment_model

IMPLANT = r"C:\Users\ana\AppData\Local\Temp\hostsvc.exe"
UPDATER = r"C:\Users\{u}\AppData\Local\CloudSync\Update\syncupdate.exe"


def _case(parent_path, parent_company, *, extra=(), device="WKS-01"):
    parent = proc("hostsvc.exe", f'"{parent_path}"', "explorer.exe", device=device, pid=4100, ppid=900,
                  path=parent_path, signer=parent_company, when=at(0))
    child = proc("cmd.exe", 'cmd.exe /c "del /q notes.tmp"', "hostsvc.exe", device=device, pid=4200, ppid=4100,
                 path=r"C:\Windows\System32\cmd.exe", signer="Example Corp OS", when=at(1))
    tel = telemetry(procs=[parent, child, *extra])
    return tel, parent, child


def _decide(tel, parent, child, *, retrieved_parent=True, disposition="benign"):
    env = build_environment_model(tel)
    ancestry = seed_ancestry(tel, [child["event_id"]])
    shown = [parent["event_id"]] if retrieved_parent else []
    return benign_guard_v2_decision(disposition, ancestry, shown, complete=True, telemetry=tel, environment=env)


def test_a_retrieved_user_folder_parent_with_no_company_withholds_the_benign():
    tel, parent, child = _case(IMPLANT, "")
    decision = _decide(tel, parent, child)
    assert decision["version"] == GUARD_V2_VERSION and decision["applied"] is True
    [fact] = decision["risk_facts"]
    assert fact["role"] == "parent" and fact["company"] is None and "no company string" in fact["fact"]
    assert fact["rarity_measurable"] is False  # one host: "1 of 1" says nothing


def test_a_common_updater_with_a_company_is_not_withheld():
    """The look-alike: a per-user updater on most hosts, declaring its company."""
    hosts = [f"WKS-{i:02d}" for i in range(1, 7)]
    extra = [proc("syncupdate.exe", "syncupdate.exe /silent", "explorer.exe", device=h, pid=300 + i,
                  path=UPDATER.format(u=f"user{i}"), signer="Example Cloud Inc", when=at(i))
             for i, h in enumerate(hosts)]
    path = UPDATER.format(u="user0")
    tel, parent, child = _case(path, "Example Cloud Inc", extra=extra)
    # Same path on several hosts: the case's own parent path is shared by the extra rows below.
    extra_same = [proc("syncupdate.exe", "syncupdate.exe /silent", "explorer.exe", device=h, pid=500 + i,
                       path=path, signer="Example Cloud Inc", when=at(10 + i)) for i, h in enumerate(hosts)]
    tel, parent, child = _case(path, "Example Cloud Inc", extra=[*extra, *extra_same])
    decision = _decide(tel, parent, child)
    assert decision["applied"] is False and decision["risk_facts"] == []


def test_a_rare_user_folder_image_is_withheld_even_with_a_company_when_rarity_is_measurable():
    """Rare means rarer than the typical binary here (ATH-013's definition): the implant
    runs on 1 of 5 hosts while the typical image runs on all five."""
    hosts = [f"WKS-{i:02d}" for i in range(1, 6)]
    common = [proc(name, name, "explorer.exe", device=h, pid=700 + 10 * i + k, path=path, signer="Tool Ltd",
                   when=at(i))
              for i, h in enumerate(hosts)
              for k, (name, path) in enumerate((("tool.exe", r"C:\Program Files\Tool\tool.exe"),
                                                ("cmd.exe", r"C:\Windows\System32\cmd.exe")))]
    tel, parent, child = _case(IMPLANT, "Some Company", extra=common)
    decision = _decide(tel, parent, child)
    assert decision["applied"] is True
    [fact] = decision["risk_facts"]
    assert fact["rare"] is True and fact["rarity_measurable"] is True and "is rare here" in fact["fact"]
    assert decision["rarity"]["definition"] == "path_prevalence.is_rare"


def test_an_unretrieved_parent_contributes_no_fact_but_v1_still_withholds():
    tel, parent, child = _case(IMPLANT, "")
    decision = _decide(tel, parent, child, retrieved_parent=False)
    assert decision["applied"] is True and decision["risk_facts"] == []
    assert "ancestry not retrieved" in decision["reason"]


def test_a_parent_that_predates_the_capture_no_longer_blocks_a_benign_once_process_tree_ran_on_the_seed():
    """The one relaxation: the seed names its parent instance, no row carries it, and the
    run walked the seed with process_tree -- so it looked, and nothing could be found."""
    child = proc("svchost.exe", "svchost.exe -k netsvcs", "services.exe", device="WKS-01", pid=880, ppid=640,
                 path=r"C:\Windows\System32\svchost.exe", signer="Example Corp OS", when=at(0),
                 guid="g:svc", parent_guid="g:before-capture")
    tel = telemetry(procs=[child])
    env = build_environment_model(tel)
    tree = {"tool": "process_tree", "arguments": {"device": "WKS-01", "pid": None, "process_guid": "g:svc"}}
    decision = benign_guard_v2_decision("benign", seed_ancestry(tel, [child["event_id"]]), [], complete=True,
                                        telemetry=tel, environment=env, tool_calls=[tree])
    assert decision["applied"] is False and decision["parents_predating_capture"] == [child["event_id"]]
    assert decision["ancestry_unavailable"] == [
        {"event_id": child["event_id"], "reason": "identity_unmatched", "relaxed": True}]


def test_malicious_and_abstain_are_never_touched():
    tel, parent, child = _case(IMPLANT, "")
    for disposition in ("malicious", "abstain"):
        assert _decide(tel, parent, child, disposition=disposition)["applied"] is False


# ---- Why a parent is missing: four situations, one relaxation -------------------------------

def _lone_seed(**kwargs):
    return proc("cmd.exe", "cmd.exe /c ver", "loader.exe", device="WKS-07", pid=kwargs.pop("pid", 5100),
                path=r"C:\Windows\System32\cmd.exe", signer="Example Corp OS", when=at(5), **kwargs)


def _v2(tel, seed, *, calls=(), shown=()):
    return benign_guard_v2_decision("benign", seed_ancestry(tel, [seed["event_id"]]), list(shown), complete=True,
                                    telemetry=tel, environment=build_environment_model(tel), tool_calls=list(calls))


def test_seed_ancestry_says_why_the_parent_is_missing():
    """Four situations used to leave the same empty list, and all four passed as "predates
    the capture". Only an unmatched identity means that; the others are a pid the source
    cannot resolve, or never recorded."""
    unmatched = _lone_seed(pid=5101, ppid=77, guid="g:seed-u", parent_guid="g:never-seen")
    absent = _lone_seed(pid=5102, ppid=4242)
    ambiguous = _lone_seed(pid=5103, ppid=6000)
    holders = [proc(n, n, "services.exe", device="WKS-07", pid=6000, when=at(i))
               for i, n in enumerate(("worker-a.exe", "worker-b.exe"))]
    no_pid = _lone_seed(pid=5104)
    no_pid["parent_process_id"] = None
    tel = telemetry(procs=[unmatched, absent, ambiguous, *holders, no_pid])
    ids = [unmatched["event_id"], absent["event_id"], ambiguous["event_id"], no_pid["event_id"]]
    reasons = {a["event_id"]: a["parent_missing"] for a in seed_ancestry(tel, ids)}
    assert reasons == dict(zip(ids, ("identity_unmatched", "pid_absent", "pid_ambiguous", "no_parent_pid"),
                               strict=True))


def test_only_identity_unmatched_with_a_process_tree_on_the_seed_is_relaxed():
    """Every other missing reason still withholds, and says which one it was. An unmatched
    identity the run never walked withholds too: the relaxation rewards looking, not the gap."""
    unmatched = _lone_seed(ppid=77, guid="g:seed-u", parent_guid="g:never-seen")
    not_walked = _v2(telemetry(procs=[unmatched]), unmatched)
    assert not_walked["applied"] is True and "(identity_unmatched)" in not_walked["reason"]
    assert not_walked["parents_predating_capture"] == []
    absent = _lone_seed(ppid=4242)
    no_pid = _lone_seed()
    no_pid["parent_process_id"] = None
    for reason, seed in (("pid_absent", absent), ("no_parent_pid", no_pid)):
        walked = {"tool": "process_tree", "arguments": {"device": "WKS-07", "pid": 5100, "process_guid": ""}}
        decision = _v2(telemetry(procs=[seed]), seed, calls=[walked])
        assert decision["applied"] is True and f"({reason})" in decision["reason"]
        assert decision["ancestry_unavailable"] == [
            {"event_id": seed["event_id"], "reason": reason, "relaxed": False}]


def test_a_refused_or_elsewhere_process_tree_does_not_count_as_walking_the_seed():
    """A refused call returned nothing, and a walk on another host or of another process
    established nothing about this seed's ancestry."""
    seed = _lone_seed(ppid=77, guid="g:seed-u", parent_guid="g:never-seen")
    other = proc("notepad.exe", "notepad", "explorer.exe", device="WKS-07", pid=5200, guid="g:other", when=at(6))
    tel = telemetry(procs=[seed, other])
    calls = [
        {"tool": "process_tree", "refused": True,
         "arguments": {"device": "WKS-07", "pid": None, "process_guid": "g:seed-u"}},
        {"tool": "process_tree", "arguments": {"device": "WKS-99", "pid": None, "process_guid": "g:seed-u"}},
        {"tool": "process_tree", "arguments": {"device": "WKS-07", "pid": None, "process_guid": "g:other"}},
    ]
    assert _v2(tel, seed, calls=calls)["applied"] is True
    by_pid = {"tool": "process_tree", "arguments": {"device": "WKS-07", "pid": 5100, "process_guid": ""}}
    assert _v2(tel, seed, calls=[by_pid])["applied"] is False  # the pid resolves to exactly this seed


def test_a_parent_seen_only_as_a_network_row_leaves_its_image_unknown():
    """A connection row carrying the parent's identity counted as the parent under v1, but it
    records no image: the guard cannot judge the parent from it, so it must not pass it."""
    from _builders import net

    seed = _lone_seed(ppid=77, guid="g:seed-n", parent_guid="g:net-only")
    conn = net("loader.exe", "203.0.113.9", device="WKS-07", guid="g:net-only", when=at(4))
    decision = _v2(telemetry(procs=[seed], nets=[conn]), seed, shown=[conn["event_id"]])
    assert decision["applied"] is True and "parent image unknown" in decision["reason"]
    assert decision["seeds"][0]["parent_retrieved"] is True  # v1's reading, kept beside it
    assert decision["seeds"][0]["parent_process_retrieved"] is False


def test_guard_v1_output_is_unchanged_by_the_new_ancestry_fields():
    """Guard v1 is operational-v7's and frozen: seed_ancestry's additive fields must not reach
    its decision, or a replayed v7 decision would stop matching the sealed one."""
    from ath.agent.benign_guard import benign_guard_decision

    seed = _lone_seed(ppid=77, guid="g:seed-u", parent_guid="g:never-seen")
    v1 = benign_guard_decision("benign", seed_ancestry(telemetry(procs=[seed]), [seed["event_id"]]), [])
    assert v1 == {
        "version": "benign-guard-v1", "applied": True, "model_disposition": "benign",
        "seeds": [{"event_id": seed["event_id"], "process_name": "cmd.exe", "parent_process_name": "loader.exe",
                   "parent_identified_by": "identity", "parent_event_ids": [], "parent_retrieved": False}],
        "reason": (f"benign withheld, ancestry not retrieved -- seed process cmd.exe [{seed['event_id']}]: its "
                   "parent loader.exe has no record in this telemetry, so its ancestry could not be established"),
    }


# ---- One rarity definition, one company reading ---------------------------------------------

def test_rarity_is_ath013s_definition_not_a_private_median_of_host_counts():
    """The guard used to call an image rare when its host count was at or below the median
    host count, so on a 4-host slice an app on 2 of 4 hosts was rare to the guard and not to
    ATH-013. One estate gets one answer: the guard asks path_prevalence.is_rare at
    HuntConfig's ratio, the question ATH-013 and the seed veto ask."""
    app = r"C:\Users\{u}\AppData\Local\NoteKeeper\notekeeper.exe"
    hosts = ("WKS-01", "WKS-02", "WKS-03", "WKS-04")
    rows = [proc("cmd.exe", "cmd", "explorer.exe", device=h, pid=100 + i, when=at(i)) for i, h in enumerate(hosts)]
    apps = [proc("notekeeper.exe", "nk", "explorer.exe", device=h, pid=200 + i, when=at(i), signer="NoteKeeper Ltd",
                 path=app.format(u=f"user{i}")) for i, h in enumerate(hosts[:2])]
    child = proc("cmd.exe", "cmd /c ver", "notekeeper.exe", device="WKS-01", pid=300, ppid=200, when=at(9))
    tel = telemetry(procs=[*rows, *apps, child])
    env = build_environment_model(tel)
    assert not env.path_prevalence.is_rare(apps[0]["file_path"], 0.5)
    decision = benign_guard_v2_decision("benign", seed_ancestry(tel, [child["event_id"]]), [apps[0]["event_id"]],
                                        complete=True, telemetry=tel, environment=env)
    assert decision["applied"] is False and decision["risk_facts"] == []


def test_the_fact_says_when_rarity_cannot_be_measured_and_what_reach_would_be_needed():
    """On two hosts where the typical image runs on both, the bar is 0.5 x 100% x 2 = one
    host, and nothing runs on fewer. "Not rare" there would be a claim the data cannot
    support, so the record says rarity was not measurable, and why."""
    rows = [proc("cmd.exe", "cmd", "explorer.exe", device=h, pid=100 + i, when=at(i))
            for i, h in enumerate(("WKS-01", "WKS-02"))]
    tel, parent, child = _case(IMPLANT, "", extra=rows)
    decision = _decide(tel, parent, child)
    [fact] = decision["risk_facts"]
    assert fact["rarity_measurable"] is False and "rarity not measurable" in fact["fact"]
    assert "smallest reach an image can have is 1 host" in fact["fact"]
    assert decision["rarity"]["measurable"] is False


def test_a_placeholder_company_is_no_company():
    """Sysmon writes '-' for an image without version info, and a frame read back through
    pandas holds 'nan': neither is a company an implant can stand behind."""
    for placeholder in ("-", "?", "nan", "None", "<NA>", "   "):
        tel, parent, child = _case(IMPLANT, placeholder)
        [fact] = _decide(tel, parent, child)["risk_facts"]
        assert fact["company"] is None and "no company string" in fact["fact"], placeholder
