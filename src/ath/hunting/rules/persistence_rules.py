"""Autorun persistence changes that are visible on a command line.

The watchlist has long carried T1547.001 as "the most common Windows persistence
mechanism, entirely invisible here" -- true of the registry itself, since Sysmon 12/13
(registry events) map to no canonical table. But an operator working through a shell
usually writes the key with ``reg.exe``, and ``reg.exe`` has a command line.
"""

from __future__ import annotations

import re

import pandas as pd

from ath.hunting.base import SCRIPT_INTERPRETERS, Detector, register
from ath.hunting.finding import Evidence, Finding, Severity
from ath.hunting.indicators import truncate
from ath.hunting.path_class import USER_WRITABLE, classify_path
from ath.schema import EVENT_PROCESS
from ath.telemetry.loader import Telemetry

# reg add|delete <hive>\...\CurrentVersion\Run|RunOnce[Ex], or the policy-configured
# ...\CurrentVersion\Policies\Explorer\Run. The hive is HKCU/HKLM (or spelled out), or a
# loaded user hive HKU\<SID> (HKEY_USERS\<SID>) -- how one account's Run key is written
# from another account's session. The key may be quoted or under Wow6432Node, and may end
# in one trailing backslash; it must *end* at the Run key, so ...\Run\Something or
# ...\RunServices do not match.
_RUN_KEY = re.compile(
    r"\breg(?:\.exe)?\"?\s+(?P<verb>add|delete)\s+\"?"
    r"(?P<hive>hkcu|hklm|hkey_current_user|hkey_local_machine|(?:hku|hkey_users)\\[^\\\"\s]+)\\"
    r"(?P<key>[^\"\s]*?\\currentversion\\(?:policies\\explorer\\run|runonceex|runonce|run))"
    r"\\?(?=[\"\s]|$)",
    re.IGNORECASE,
)
_VALUE_NAME = re.compile(r"\s/v\s+(\"[^\"]*\"|\S+)", re.IGNORECASE)
_VALUE_DATA = re.compile(r"\s/d\s+(\"(?:[^\"\\]|\\.)*\"|\S+)", re.IGNORECASE)

# schtasks accepts its switches with a dash as well as a slash.
_SCHTASKS_CREATE = re.compile(r"\bschtasks(?:\.exe)?\"?\s+.*?[/-]create\b", re.IGNORECASE)
_TASK_RUN = re.compile(r"\s[/-]tr\s+(\"(?:[^\"\\]|\\.)*\"|'[^']*'|\S+)", re.IGNORECASE)
_CANDIDATE = r"(?i)currentversion\\(?:run|policies\\explorer\\run)|schtasks"

# Launchers whose own location says nothing about what they run: a task or Run value that
# starts powershell.exe or rundll32.exe from System32 runs whatever its argument names.
# The interpreters and LOLBins the rules share, plus the three that load a file by path.
LAUNCHERS: frozenset[str] = SCRIPT_INTERPRETERS | {"rundll32.exe", "regsvr32.exe", "mshta.exe"}
_TOKEN = re.compile(r"\"[^\"]*\"|'[^']*'|\S+")
_FILE_EXTENSION = re.compile(
    r"\.(?:exe|com|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|dll|ocx|cpl|scr)$", re.IGNORECASE,
)

# Environment variables that expand into a user-writable directory. A task action is
# often written as %TEMP%\x.exe precisely because the expansion differs per user.
_USER_WRITABLE_VARS = re.compile(
    r"%(?:temp|tmp|appdata|localappdata|public|programdata|userprofile%\\downloads)%?",
    re.IGNORECASE,
)


def _unquote(value: str) -> str:
    return value.strip().strip("'").strip('"').replace('\\"', '"').strip('"').strip()


def _executable_of(action: str) -> str:
    """The first token of a task action or Run value -- the thing that gets executed."""
    text = _unquote(action)
    if text.startswith('"'):
        return text[1:].split('"', 1)[0]
    match = re.match(r"(.+?\.(?:exe|com|bat|cmd|ps1|vbs|js|dll|scr))\b", text, re.IGNORECASE)
    return match.group(1) if match else text.split(" ", 1)[0]


def _first_path_argument(arguments: str) -> str:
    """The first argument that names a file: it has a directory, a drive, an environment
    variable or a script/binary extension. Switches (``/c``, ``-File``) and bare words
    (``hidden``) are skipped; ``x.dll,Entry`` names ``x.dll``."""
    for token in _TOKEN.findall(arguments):
        text = token.strip("'\"").split(",", 1)[0].strip()
        if not text or text[0] in "/-":
            continue
        if any(c in text for c in "\\/%") or re.match(r"[a-z]:", text, re.IGNORECASE):
            return text
        if _FILE_EXTENSION.search(text):
            return text
    return ""


def _launch_target(action: str) -> tuple[str, str]:
    """``(what the autorun really starts, the launcher in front of it or "")``.

    When the executable is an interpreter or LOLBin (:data:`LAUNCHERS`), the payload is its
    first path argument, and that is what gets classified: ``rundll32.exe`` lives in
    System32 whatever DLL it is told to load from a user's AppData. With no path argument
    (``powershell -enc ...``) the launcher itself is the target.
    """
    text = _unquote(action)
    tokens = _TOKEN.findall(text)
    first = tokens[0].strip("'\"") if tokens else ""
    name = first.replace("/", "\\").rsplit("\\", 1)[-1].lower()
    if name and not name.endswith(".exe") and f"{name}.exe" in LAUNCHERS:
        name += ".exe"
    if name not in LAUNCHERS:
        return _executable_of(action), ""
    payload = _first_path_argument(" ".join(tokens[1:]))
    return (payload or first), name


def _target_class(target: str) -> str:
    if _USER_WRITABLE_VARS.search(target):
        return USER_WRITABLE
    return classify_path(target)


def _describe(row: pd.Series) -> dict | None:
    command = str(row["command_line"] or "")
    run = _RUN_KEY.search(command)
    if run:
        verb = run.group("verb").lower()
        value = _VALUE_NAME.search(command)
        data = _VALUE_DATA.search(command)
        target, launcher = _launch_target(data.group(1)) if data else ("", "")
        return {
            "mechanism": "registry_run_key",
            "action": verb,
            "key": f"{run.group('hive').upper()}\\{run.group('key')}",
            "value_name": _unquote(value.group(1)) if value else "",
            "target": target,
            "launcher": launcher,
            "target_class": _target_class(target) if target else "",
        }
    if _SCHTASKS_CREATE.search(command):
        action = _TASK_RUN.search(command)
        if not action:
            return None
        target, launcher = _launch_target(action.group(1))
        target_class = _target_class(target)
        if target_class != USER_WRITABLE:
            return None
        return {
            "mechanism": "scheduled_task",
            "action": "create",
            "key": "",
            "value_name": "",
            "target": target,
            "launcher": launcher,
            "target_class": target_class,
        }
    return None


@register
class AutorunPersistenceChange(Detector):
    """ATH-015 -- Autorun persistence change via command line.

    Attacker behaviour
    ------------------
    To survive a reboot or a logoff, a foothold registers itself to start again: a value
    under ``...\\CurrentVersion\\Run`` or ``RunOnce`` (per user in HKCU, machine-wide in
    HKLM), or a scheduled task. Written from a shell, both are ``reg add`` and
    ``schtasks /create`` command lines. Removing the value (``reg delete``) is the same
    key being touched again -- by an uninstaller, or by an operator cleaning up.

    Detection shape
    ---------------
    * ``reg add`` / ``reg delete`` whose key ends in ``\\CurrentVersion\\Run``,
      ``RunOnce``, ``RunOnceEx`` or ``\\Policies\\Explorer\\Run`` (a trailing backslash
      allowed), in HKCU, HKLM or a loaded user hive ``HKU\\<SID>``.
    * ``schtasks /create`` (or ``-create``) whose ``/tr`` action executes something in a
      user-writable path (:func:`ath.hunting.path_class.classify_path`, plus
      ``%TEMP%``-style variables). A task running something from ``System32`` or
      ``Program Files`` is how software is maintained, and is deliberately not matched.
    * When the task action or Run value starts an interpreter or LOLBin
      (:data:`LAUNCHERS`: ``SCRIPT_INTERPRETERS`` plus rundll32, regsvr32, mshta), the
      path classified is its first path argument, not the launcher: ``rundll32.exe``
      in System32 loading a DLL from AppData is a user-writable autorun.

    Grouped per (host, user), like ATH-012, so ``cmd /c "reg add ..."`` and the
    ``reg.exe`` it starts are one finding citing both records.

    Severity
    --------
    HIGH when any change *adds* an autorun whose target is user-writable; MEDIUM for
    other additions and for deletions.

    What it cannot see
    ------------------
    **Registry events are unmapped.** Sysmon 12/13/14 (registry create/set/rename) have no
    canonical table, so a Run value written through the API -- by an implant, by
    PowerShell's ``Set-ItemProperty``, by an installer -- is invisible. So are Startup
    folder drops (file events, also unmapped) and tasks registered through the COM API.
    This rule sees the ``reg.exe`` and ``schtasks.exe`` variants only.
    """

    rule_id = "ATH-015"
    title = "Autorun persistence change via command line"
    severity = Severity.MEDIUM
    description = (
        "reg add/delete on a CurrentVersion\\Run or RunOnce key, or schtasks /create with "
        "an action in a user-writable path."
    )
    fields_used = (
        "command_line", "process_name", "parent_process_name", "device", "user", "timestamp",
    )
    tables = frozenset({EVENT_PROCESS})
    false_positives = (
        "Software installers and login scripts that register a Run value with reg.exe.",
        "Uninstallers removing their own Run value (reg delete).",
        "Per-user applications (updaters, sync clients) scheduling a task that runs from "
        "AppData.",
        "Administrators configuring kiosk or lab machines to launch an application at logon.",
    )

    def detect(self, telemetry: Telemetry) -> list[Finding]:
        procs = telemetry.processes
        if procs.empty:
            return []
        commands = procs["command_line"].astype("string").fillna("")
        candidate = commands.str.contains(_CANDIDATE, regex=True)
        grouped: dict[tuple[str, str], list[tuple[pd.Series, dict]]] = {}
        for _, row in procs[candidate].sort_values("timestamp").iterrows():
            change = _describe(row)
            if change is not None:
                grouped.setdefault((str(row["device"]), str(row["user"])), []).append((row, change))

        findings = []
        for (device, user), items in sorted(grouped.items()):
            changes = [c for _, c in items]
            added_writable = any(
                c["action"] in ("add", "create") and c["target_class"] == USER_WRITABLE
                for c in changes
            )
            severity = Severity.HIGH if added_writable else Severity.MEDIUM
            described = sorted({
                (f"{c['action']} {c['key']} value '{c['value_name']}'"
                 + (f" -> {c['target']}" if c["target"] else "")
                 + (f" via {c['launcher']}" if c["launcher"] else ""))
                if c["mechanism"] == "registry_run_key"
                else f"scheduled task created to run {c['target']}"
                + (f" via {c['launcher']}" if c["launcher"] else "")
                for c in changes
            })
            evidence = tuple(
                Evidence(
                    event_id=str(row["event_id"]), timestamp=row["timestamp"],
                    summary=(
                        f"{row['parent_process_name']} -> {row['process_name']}: "
                        f"{truncate(str(row['command_line']), 160)}"
                    ),
                )
                for row, _ in items
            )
            findings.append(self.make_finding(
                device=device, user=user, evidence=evidence, severity=severity,
                reason=(
                    f"Autorun configuration changed on {device} by '{user}': "
                    f"{'; '.join(described)}."
                    + (" At least one addition starts an executable from a user-writable "
                       "path, which is where a dropped payload lives." if added_writable else "")
                    + " Registry events are not ingested, so changes made through the API "
                    "would not appear here."
                ),
                metadata={
                    "mechanisms": sorted({c["mechanism"] for c in changes}),
                    "actions": sorted({c["action"] for c in changes}),
                    "keys": sorted({c["key"] for c in changes if c["key"]}),
                    "value_names": sorted({c["value_name"] for c in changes if c["value_name"]}),
                    "targets": sorted({c["target"] for c in changes if c["target"]}),
                    "launchers": sorted({c["launcher"] for c in changes if c["launcher"]}),
                    "user_writable_target": added_writable,
                    "command_line": str(items[0][0]["command_line"]),
                    "process_name": str(items[0][0]["process_name"]),
                    "parent_process": str(items[0][0]["parent_process_name"]),
                },
            ))
        return findings
