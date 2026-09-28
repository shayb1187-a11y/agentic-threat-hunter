"""Detections over *where* a process image lives, relative to the rest of the estate.

ATH-013 exists because of a measured blind spot: on the holdout-v1 Windows cases the
deterministic pipeline raised nothing, and the attack's first foothold was an unsigned
binary with a service-like name running out of a user's ``AppData\\Local\\Temp``,
launched by ``explorer.exe``. No rule read the image path at all.
"""

from __future__ import annotations

import pandas as pd

from ath.environment.model import ImagePathPrevalence, image_path_prevalence
from ath.hunting.base import Detector, register
from ath.hunting.company import normalise_company
from ath.hunting.finding import Evidence, Finding, Severity
from ath.hunting.indicators import truncate
from ath.hunting.path_class import (
    USER_WRITABLE,
    classify_path,
    image_name,
    profile_neutral_path,
)
from ath.schema import EVENT_PROCESS
from ath.telemetry.loader import Telemetry

# Windows service and system binary names an implant is commonly named after or near.
# Deliberately small and declared: each is a process every Windows host runs from
# \Windows\System32 (or \Windows for explorer), so a copy of the name anywhere
# user-writable is the defining shape of T1036.005. Stems, lower-case, no extension.
SYSTEM_BINARY_NAMES: tuple[str, ...] = (
    "svchost", "services", "lsass", "csrss", "winlogon", "spoolsv",
    "taskhostw", "dllhost", "rundll32", "conhost", "explorer",
)

# Publishers whose products are *designed* to install per user, into AppData, without
# administrator rights -- so their binaries are user-writable, and on an estate that is
# mid-rollout, rare. Each entry names why it is here. Matching lowers ATH-013's severity
# to LOW; it never suppresses the finding, and it never lowers a system-name look-alike.
#
# What the match is worth: on Winlogbeat/Sysmon telemetry ``signer`` is the version-info
# ``Company`` string, which the binary states about itself. An implant can claim to be
# Microsoft. That is why this lowers severity and does not clear anything -- the finding
# still exists, still cites the path, and still says the publisher is self-declared.
DECLARED_PER_USER_PUBLISHERS: dict[str, str] = {
    "microsoft corporation": (
        "OneDrive, Teams (classic) and VS Code's user installer install into "
        "%LOCALAPPDATA% per user by design, and their updaters run from there"
    ),
    "zoom video communications, inc.": "Zoom's default installer is per-user, into %APPDATA%\\Zoom",
    "google llc": "Chrome's per-user install and GoogleUpdate run from %LOCALAPPDATA%\\Google",
    "google inc.": "older Chrome/GoogleUpdate builds carry this company string",
    "mozilla corporation": "Firefox's per-user installer and its maintenance/update agent",
    "slack technologies, inc.": "Slack installs per user into %LOCALAPPDATA%\\slack via Squirrel",
    "github, inc.": "GitHub Desktop installs per user into %LOCALAPPDATA% via Squirrel",
    "sysinternals - www.sysinternals.com": (
        "Sysinternals tools are distributed as portable executables and are routinely "
        "run straight from Downloads"
    ),
}

_EXPLORER = "explorer.exe"


def edit_distance(a: str, b: str) -> int:
    """Optimal-string-alignment distance: insertions, deletions, substitutions and swaps of
    two adjacent characters each cost one.

    The swap matters because it is how look-alike names are made: ``scvhost`` is one
    keystroke-transposition from ``svchost``, not two substitutions.
    """
    if a == b:
        return 0
    if not a or not b:
        return len(a) or len(b)
    rows = [list(range(len(b) + 1))] + [[i] + [0] * len(b) for i in range(1, len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            rows[i][j] = min(rows[i - 1][j] + 1, rows[i][j - 1] + 1, rows[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                rows[i][j] = min(rows[i][j], rows[i - 2][j - 2] + 1)
    return rows[-1][-1]


def allowed_distance(system_name: str, max_distance: int = 2) -> int:
    """How many edits from ``system_name`` still read as imitating it: one per four
    characters of the name, at least one, at most ``max_distance``.

    Proportional, so an edit costs a short name as much of its identity as a long one:
    two edits leave ``lsass`` three of its five letters (and make ``less``, a pager every
    per-user Git install ships, a look-alike), while ``taskhostw`` with two edits is still
    recognisably itself.
    """
    return min(max_distance, max(1, len(system_name) // 4))


def lookalike_of(name: str, max_distance: int = 2) -> tuple[str, int] | None:
    """The system binary ``name`` imitates, and how closely, or ``None``.

    Compared on the stem (``svch0st.exe`` -> ``svch0st``), case-insensitively, with
    :func:`edit_distance` (transpositions included) against :func:`allowed_distance` of the
    system name. An exact name match is a look-alike at distance 0 -- the most direct form
    of the technique is to use the name unchanged, in the wrong folder.
    """
    stem = image_name(name)
    if stem.endswith(".exe"):
        stem = stem[:-4]
    if not stem:
        return None
    best: tuple[str, int] | None = None
    for system in SYSTEM_BINARY_NAMES:
        distance = edit_distance(stem, system)
        if distance <= allowed_distance(system, max_distance) and (best is None or distance < best[1]):
            best = (system + ".exe", distance)
    return best


def _text(row: pd.Series, column: str) -> str:
    value = row.get(column, "")
    return "" if value is None or pd.isna(value) else str(value)


def parent_record(procs: pd.DataFrame, row: pd.Series) -> pd.Series | None:
    """The process-create record of ``row``'s parent, if the telemetry holds it.

    Instance identity first (``parent_process_guid`` against ``process_guid``), because a
    PID is reused and a GUID is not. Otherwise the latest earlier start on the same host
    with the same name and PID -- stated as the weaker join it is.
    """
    guid = _text(row, "parent_process_guid")
    if guid and "process_guid" in procs.columns:
        match = procs[procs["process_guid"].astype("string") == guid]
        if not match.empty:
            return match.iloc[0]
    name = _text(row, "parent_process_name").lower()
    pid = row.get("parent_process_id")
    if not name or pid is None or pd.isna(pid):
        return None
    same = procs[
        (procs["device"] == row["device"])
        & (procs["process_name"].astype("string").str.lower() == name)
        & (procs["process_id"] == pid)
        & (procs["timestamp"] <= row["timestamp"])
    ]
    return None if same.empty else same.sort_values("timestamp").iloc[-1]


def _child_count(procs: pd.DataFrame, group: pd.DataFrame) -> int:
    """How many processes the image's executions on this host started."""
    guids = {g for g in group.get("process_guid", pd.Series(dtype="string")).astype("string") if g}
    if guids and "parent_process_guid" in procs.columns:
        by_guid = procs["parent_process_guid"].astype("string").isin(guids)
        if by_guid.any():
            return int(by_guid.sum())
    name = str(group.iloc[0]["process_name"]).lower()
    pids = {p for p in group["process_id"] if p is not None and not pd.isna(p)}
    if not pids:
        return 0
    first = group["timestamp"].min()
    children = procs[
        (procs["device"] == group.iloc[0]["device"])
        & (procs["parent_process_name"].astype("string").str.lower() == name)
        & (procs["parent_process_id"].isin(pids))
        & (procs["timestamp"] >= first)
    ]
    return int(len(children))


@register
class RareUserWritableImage(Detector):
    """ATH-013 -- An executable ran from a user-writable path that is rare here.

    Attacker behaviour
    ------------------
    A first-stage payload has to be written somewhere the compromised user can write,
    and then run. That is ``AppData``, ``Temp``, ``Downloads``, ``Users\\Public`` or
    ``ProgramData`` -- and it is usually named to blend in (``svcmon.exe``,
    ``scvhost.exe``). On the holdout it was launched by ``explorer.exe``: the user ran it.

    Detection shape: two conditions, both relative
    ----------------------------------------------
    1. **Where**: :func:`ath.hunting.path_class.classify_path` says ``user-writable``.
    2. **How rare**: the share of hosts that ran this image *path* is below
       ``rare_image_median_ratio`` x the median share across every image path in this
       telemetry. Never an absolute host count -- an absolute ">= 3 hosts" heuristic
       once flagged 7 of 8 accounts in this project, and the same mistake here would be
       "every per-user install on a small estate". Paths are compared profile-neutrally
       (``C:\\Users\\*\\...``), so one per-user install on many hosts is one common path.

    User-writable alone would fire on every OneDrive, Teams and browser updater; rarity
    alone would fire on every one-off admin tool in ``System32``. Together they describe
    a binary the estate does not normally run, from a place anyone can drop one.

    Evidence
    --------
    The first execution of the path on the host, its parent's own process-create record
    when the telemetry holds it, and the number of processes the image went on to start
    (an implant that spawns ``cmd.exe`` forty times is doing something).

    Severity
    --------
    * **HIGH** when the image name is a Windows service/system binary name or within
      :func:`allowed_distance` of one (one edit per four characters of the system name,
      at least one, at most ``lookalike_max_distance``; a swap of adjacent letters is one
      edit) -- see :data:`SYSTEM_BINARY_NAMES`. The real ones never run from a
      user-writable path, so the imitation is itself the evidence.
    * **LOW** when the self-declared publisher is on
      :data:`DECLARED_PER_USER_PUBLISHERS` and the name is not a look-alike.
    * **MEDIUM** otherwise, including an image carrying no version information at all.

    What it cannot see
    ------------------
    With fewer than two process-reporting hosts every path is on 100% of the estate and
    nothing is rarer than anything else; the rule is then silent, and that silence means
    "unmeasurable", not "nothing rare" (see ``ImagePathPrevalence.measurable``). Images
    under ``Desktop`` or ``Documents`` are not user-writable in this classifier's
    vocabulary. A signature verdict is not available from Sysmon 1, so "unsigned" is
    approximated by the absence of a version-info company, never asserted.
    """

    rule_id = "ATH-013"
    title = "Executable run from a user-writable path that is rare in this environment"
    severity = Severity.MEDIUM
    description = (
        "A process image in AppData/Temp/Downloads/Users\\Public/ProgramData whose path "
        "ran on a smaller share of hosts than the environment's median image path. "
        "Raised to HIGH for names imitating Windows system binaries."
    )
    fields_used = (
        "file_path", "process_name", "parent_process_name", "signer", "device", "user",
        "timestamp", "process_guid", "parent_process_guid", "process_id",
        "parent_process_id",
    )
    # Instance-identity columns only locate the parent record and count children, which
    # appear in evidence and metadata and never decide whether or how severely the rule
    # fires. `signer` is NOT optional: it lowers severity, and severity is on the
    # required side of the line (see Detector.optional_fields).
    optional_fields = frozenset({
        "process_guid", "parent_process_guid", "process_id", "parent_process_id",
    })
    tables = frozenset({EVENT_PROCESS})
    false_positives = (
        "Per-user installers and updaters mid-rollout -- OneDrive, Teams, Zoom, Chrome/"
        "Edge/Firefox updaters, VS Code user install. Lowered to LOW when the self-declared "
        "publisher is on DECLARED_PER_USER_PUBLISHERS; never suppressed.",
        "Portable tools run straight from Downloads (Sysinternals, PuTTY, 7-Zip portable) "
        "by one administrator on one host.",
        "Installer bootstrappers that unpack a randomly named EXE into %TEMP% and run it once.",
        "Developer tooling and build outputs under AppData on the few machines that build.",
        "Small estates: on three hosts one host is already a third of the estate, so any "
        "one-host tool in a user-writable path reads as rare.",
    )

    def detect(self, telemetry: Telemetry) -> list[Finding]:
        procs = telemetry.processes
        if procs.empty or "file_path" not in procs.columns:
            return []
        prevalence = image_path_prevalence(procs)
        if not prevalence.measurable:
            return []

        paths = procs["file_path"].astype("string").fillna("")
        writable = paths.map(lambda p: classify_path(p) == USER_WRITABLE).astype(bool)
        candidates = procs[writable]
        if candidates.empty:
            return []
        ratio = self.config.rare_image_median_ratio
        keys = candidates["file_path"].astype("string").map(profile_neutral_path)
        rare = keys.map(lambda k: prevalence.is_rare(k, ratio)).astype(bool)
        candidates = candidates.assign(_path_key=keys)[rare]

        findings: list[Finding] = []
        for (_device, path_key), group in candidates.groupby(["device", "_path_key"], sort=True):
            group = group.sort_values("timestamp")
            findings.append(self._finding(procs, group, str(path_key), prevalence))
        return findings

    def _finding(
        self, procs: pd.DataFrame, group: pd.DataFrame, path_key: str,
        prevalence: ImagePathPrevalence,
    ) -> Finding:
        row = group.iloc[0]
        name = _text(row, "process_name") or image_name(_text(row, "file_path"))
        parent_name = _text(row, "parent_process_name")
        company = normalise_company(row.get("signer"))
        lookalike = lookalike_of(name, self.config.lookalike_max_distance)
        publisher_reason = DECLARED_PER_USER_PUBLISHERS.get(company.lower())
        hosts = len(prevalence.hosts_by_path.get(path_key, ()))
        fraction = prevalence.fraction(path_key)
        children = _child_count(procs, group)
        parent = parent_record(procs, row)

        if lookalike is not None:
            severity = Severity.HIGH
            closeness = (
                "identical to" if lookalike[1] == 0
                else f"within edit distance {lookalike[1]} of"
            )
            grade = (
                f"The name {name} is {closeness} the Windows system binary "
                f"{lookalike[0]}, which never runs from a user-writable path."
            )
        elif publisher_reason is not None:
            severity = Severity.LOW
            grade = (
                f"Its self-declared publisher '{company}' is on the declared per-user "
                f"publisher list ({publisher_reason}), so severity is lowered to LOW. The "
                "company string is stated by the binary itself, not verified."
            )
        else:
            severity = Severity.MEDIUM
            grade = (
                "It carries no version-info company at all." if not company else
                f"Its self-declared company '{company}' is not on the declared per-user "
                "publisher list, and is not verified either way."
            )

        evidence = [Evidence(
            event_id=str(row["event_id"]), timestamp=row["timestamp"],
            summary=(
                f"{parent_name or '(unknown parent)'} started {name} from "
                f"{_text(row, 'file_path')}: {truncate(_text(row, 'command_line'), 140)}"
            ),
        )]
        if parent is not None:
            evidence.append(Evidence(
                event_id=str(parent["event_id"]), timestamp=parent["timestamp"],
                summary=(
                    f"parent {_text(parent, 'process_name')} started from "
                    f"{_text(parent, 'file_path') or '(no path recorded)'} by "
                    f"{_text(parent, 'parent_process_name') or '(unknown)'}"
                ),
            ))

        return self.make_finding(
            device=str(row["device"]), user=_text(row, "user"), evidence=tuple(evidence),
            severity=severity,
            reason=(
                f"{name} ran from the user-writable path {_text(row, 'file_path')}. That "
                f"path ran on {hosts} of {prevalence.host_count} hosts ({fraction:.0%}), "
                f"against a median of {prevalence.median_fraction:.0%} across every image "
                f"path in this environment, so it is rarer than the typical binary here. "
                f"It started {children} child process(es) on this host and executed "
                f"{len(group)} time(s). {grade}"
            ),
            metadata={
                "process_name": name,
                "parent_process": parent_name,
                "file_path": _text(row, "file_path"),
                "image_path_key": path_key,
                "path_class": USER_WRITABLE,
                "signer": company,
                "company": company,
                "host_fraction": round(fraction, 4),
                "median_host_fraction": round(prevalence.median_fraction, 4),
                "hosts_with_path": hosts,
                "host_count": prevalence.host_count,
                "rarity_ratio": self.config.rare_image_median_ratio,
                "executions": int(len(group)),
                "child_process_count": children,
                "parent_event_id": str(parent["event_id"]) if parent is not None else "",
                "launched_by_shell": parent_name.lower() == _EXPLORER,
                "lookalike_of": lookalike[0] if lookalike else "",
                "lookalike_distance": lookalike[1] if lookalike else None,
                "declared_publisher": publisher_reason is not None,
            },
        )
