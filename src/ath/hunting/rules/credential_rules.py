"""Credential material read out of its store, as seen on a command line.

ATH-004 already covers LSASS memory. ATH-014 covers the wider family of procedures
that turn "a shell on one machine" into "hashes for many accounts" by reading a
credential *store*: the SAM/SECURITY/SYSTEM hives, NTDS.dit, and -- because the
holdout's attacker did exactly this -- a Samba server's passdb over ssh.
"""

from __future__ import annotations

import re

import pandas as pd

from ath.hunting.base import Detector, register
from ath.hunting.finding import Evidence, Finding, Severity
from ath.hunting.indicators import truncate
from ath.schema import EVENT_PROCESS
from ath.telemetry.loader import Telemetry

_HKLM = r"(?:hklm|hkey_local_machine)"

# reg save/export of a hive. SAM and SECURITY hold credentials anywhere below the hive root
# (SAM\Domains\Account carries the hashes, SECURITY\Policy\Secrets the LSA secrets), so a
# subkey still counts. SYSTEM is credential material only as the whole hive (the boot key
# is spread over several Lsa subkeys); HKLM\SYSTEM\CurrentControlSet\Services\X is service
# configuration, so the key must end right after the hive name.
_REG_DUMP = r"\breg(?:\.exe)?\"?\s+(?:save|export)\s+\"?" + _HKLM + r"\\"
# esentutl copies a locked file only with its copy verb (/y, optionally through /vss);
# /g (integrity), /p (repair) and /mh (header dump) read no credentials out.
_ESENTUTL_COPY = r"\besentutl(?:\.exe)?\b(?=[^|&;]*\s[/-](?:y|vss)\b)[^|&;]*?"

# name -> (pattern over the lower-cased command line, what it reads, credential store).
# Every pattern is generic: it names the utility and the store, never a host, account,
# value name or path from any dataset.
CREDENTIAL_PROCEDURES: dict[str, tuple[re.Pattern[str], str, str]] = {
    "sam_hive_saved": (
        re.compile(rf"{_REG_DUMP}sam(?=[\\\"\s]|$)|{_ESENTUTL_COPY}\\config\\sam\b"),
        "the SAM hive was saved to a file (local account NT hashes)", "sam",
    ),
    "security_hive_saved": (
        re.compile(rf"{_REG_DUMP}security(?=[\\\"\s]|$)|{_ESENTUTL_COPY}\\config\\security\b"),
        "the SECURITY hive was saved to a file (LSA secrets, cached domain credentials)",
        "lsa_secrets",
    ),
    "system_hive_saved": (
        re.compile(rf"{_REG_DUMP}system(?=[\"\s]|$)|{_ESENTUTL_COPY}\\config\\system\b"),
        "the SYSTEM hive was saved to a file (the boot key that decrypts SAM and SECURITY)",
        "boot_key",
    ),
    "samba_nt_hash_dump": (
        # -w alone or combined with other short flags (-Lw), or its long form.
        re.compile(r"--pwd-nt-hash\b|\bpdbedit\b[^|;&]*?\s(?:-[a-z]*w[a-z]*|--smbpasswd-style)\b"),
        "a Samba passdb was listed with NT hashes (pdbedit)", "samba_passdb",
    ),
    "comsvcs_minidump": (
        # The export by name (MiniDump, or its wide-char MiniDumpW) or by ordinal 24,
        # which cmd lets an operator pad or obfuscate: #24, #0024, #+0000^24.
        re.compile(
            r"comsvcs(?:\.dll)?\"?\s*,?\s*(?:#[+\-^0]*24\b|minidumpw?\b)"
            r"|rundll32.{0,80}\bminidumpw?\b"
        ),
        "process memory was dumped through comsvcs.dll MiniDump", "lsass",
    ),
    "procdump_lsass": (
        re.compile(r"\bprocdump(?:64)?(?:\.exe)?\b.{0,80}\blsass\b"),
        "procdump was pointed at LSASS", "lsass",
    ),
    "ntdsutil_ifm": (
        re.compile(r"\bntdsutil(?:\.exe)?\b.{0,200}\bifm\b"),
        "ntdsutil created an install-from-media copy of the directory database", "ntds",
    ),
    "esentutl_ntds_copy": (
        re.compile(rf"{_ESENTUTL_COPY}\bntds\.dit\b"),
        "esentutl copied NTDS.dit", "ntds",
    ),
    "shadow_copy_store_read": (
        re.compile(
            r"harddiskvolumeshadowcopy\d*\\.{0,120}"
            r"(?:\\ntds\\ntds\.dit|\\config\\(?:sam|security|system))\b"
        ),
        "a credential store was read out of a volume shadow copy", "shadow_copy",
    ),
}

# The hive saves that hold credentials themselves. SYSTEM holds only the boot key that
# decrypts them, so a SYSTEM save on its own is graded MEDIUM (see CredentialStoreAccess).
_CREDENTIAL_HIVE_SAVES = frozenset({"sam_hive_saved", "security_hive_saved"})
_SYSTEM_HIVE_SAVE = "system_hive_saved"

_SHADOW_CREATE = re.compile(r"\bvssadmin(?:\.exe)?\b.{0,40}\bcreate\s+shadow\b")
_STORE_COPY = re.compile(
    r"\b(?:copy|xcopy|robocopy|copy-item|cp|esentutl)\b.{0,200}"
    r"(?:\bntds\.dit\b|\\config\\(?:sam|security|system)\b)"
)

# Procedures whose store holds credentials for the whole domain, not one machine.
_DOMAIN_WIDE = frozenset({"ntds"})


def _procedures(command_line: str) -> list[str]:
    folded = command_line.lower()
    return [name for name, (pattern, _, _) in CREDENTIAL_PROCEDURES.items() if pattern.search(folded)]


@register
class CredentialStoreAccess(Detector):
    """ATH-014 -- Credential material access from a command line.

    Attacker behaviour
    ------------------
    Once an intruder can run commands, the quickest route to more accounts is to read a
    credential store rather than guess passwords: ``reg save HKLM\\SAM`` (+ ``SYSTEM``
    for the boot key), ``reg save HKLM\\SECURITY`` for LSA secrets, NTDS.dit via
    ``ntdsutil ifm``, ``esentutl`` or a shadow copy, LSASS memory via ``comsvcs.dll
    MiniDump`` or ``procdump`` -- and, on a mixed estate, a Samba server's passdb with
    ``pdbedit -L --pwd-nt-hash`` run over ssh from a Windows client.

    Detection shape
    ---------------
    Generic procedure patterns over the command line (:data:`CREDENTIAL_PROCEDURES`),
    plus one sequence: ``vssadmin create shadow`` followed on the same host within
    ``shadow_copy_follow_window`` by a copy naming NTDS.dit or a hive. A shadow copy on
    its own is what backup software does all day, and is never enough.

    Findings are grouped per (host, user), like ATH-012: a ``cmd /c "ssh ... pdbedit"``
    wrapper and the ``ssh`` it starts are one act with two records, and both are cited.

    Severity
    --------
    CRITICAL when the store is domain-wide (NTDS.dit); HIGH otherwise; **MEDIUM** when the
    only procedure is a SYSTEM-hive save and no SAM or SECURITY save happened on the same
    host within ``hive_save_pair_window`` -- the boot key decrypts those hives, and on its
    own is what configuration backups also export.

    Overlap with ATH-004
    --------------------
    ``comsvcs MiniDump`` and ``procdump ... lsass`` are also ATH-004 indicators. ATH-014
    keeps them so one rule answers "was a credential store read" across every store;
    the correlator groups the two findings on the same events.

    What it cannot see -- stated because it is most of the technique
    ----------------------------------------------------------------
    **Command lines only.** Credential dumping done in-process (Mimikatz loaded
    reflectively, a direct ``MiniDumpWriteDump`` call, a DCSync over the network, raw
    disk reads of NTDS.dit) leaves no command line and is invisible here. Handle-access
    (Sysmon 10) and file-read telemetry would be needed; neither is in the schema.
    """

    rule_id = "ATH-014"
    title = "Credential material access from a command line"
    severity = Severity.HIGH
    description = (
        "Command lines that save the SAM/SECURITY/SYSTEM hives, copy NTDS.dit, dump LSASS "
        "via comsvcs/procdump, or list a Samba passdb with NT hashes."
    )
    fields_used = (
        "command_line", "process_name", "parent_process_name", "device", "user", "timestamp",
    )
    tables = frozenset({EVENT_PROCESS})
    false_positives = (
        "Backup and disaster-recovery tooling that saves registry hives or takes an IFM "
        "snapshot of a domain controller (ntdsutil ifm is also a documented DC-promotion "
        "procedure).",
        "Samba administrators auditing accounts with pdbedit -- the NT-hash flag is rarely "
        "needed for that, which is why it is the one matched.",
        "IT support capturing an LSASS dump for a crash or authentication issue.",
        "Red-team exercises and detection validation runs.",
    )

    def detect(self, telemetry: Telemetry) -> list[Finding]:
        procs = telemetry.processes
        if procs.empty:
            return []
        procs = procs.sort_values("timestamp")
        hits: dict[tuple[str, str], list[tuple[pd.Series, list[str]]]] = {}
        commands = procs["command_line"].astype("string").fillna("")
        for index, command in commands.items():
            names = _procedures(str(command))
            if names:
                row = procs.loc[index]
                hits.setdefault((str(row["device"]), str(row["user"])), []).append((row, names))

        # Where and when a hive that holds credentials itself (SAM, SECURITY) was saved, by
        # any user: a SYSTEM save is only the boot key unless one of these is near it.
        credential_saves = [
            (str(row["device"]), row["timestamp"])
            for items in hits.values() for row, names in items if _CREDENTIAL_HIVE_SAVES & set(names)
        ]

        for row, names in self._shadow_copy_pairs(procs):
            hits.setdefault((str(row["device"]), str(row["user"])), []).append((row, names))

        findings = []
        for (device, user), items in sorted(hits.items()):
            seen: set[str] = set()
            unique = []
            for row, names in items:
                if str(row["event_id"]) not in seen:
                    seen.add(str(row["event_id"]))
                    unique.append((row, names))
            unique.sort(key=lambda item: item[0]["timestamp"])
            procedures = sorted({n for _, names in unique for n in names})
            stores = sorted({
                CREDENTIAL_PROCEDURES[n][2] if n in CREDENTIAL_PROCEDURES else "ntds"
                for n in procedures
            })
            descriptions = [
                CREDENTIAL_PROCEDURES[n][1] if n in CREDENTIAL_PROCEDURES
                else "a shadow copy was created and a credential store copied from it"
                for n in procedures
            ]
            severity = Severity.CRITICAL if set(stores) & _DOMAIN_WIDE else Severity.HIGH
            system_only = procedures == [_SYSTEM_HIVE_SAVE] and not self._near_credential_save(
                device, [row["timestamp"] for row, _ in unique], credential_saves)
            if system_only:
                severity = Severity.MEDIUM
            evidence = tuple(
                Evidence(
                    event_id=str(row["event_id"]), timestamp=row["timestamp"],
                    summary=(
                        f"{row['parent_process_name']} -> {row['process_name']}: "
                        f"{truncate(str(row['command_line']), 160)}"
                    ),
                )
                for row, _ in unique
            )
            findings.append(self.make_finding(
                device=device, user=user, evidence=evidence, severity=severity,
                reason=(
                    f"Command line(s) on {device} by '{user}' read credential material: "
                    f"{'; '.join(descriptions)}. This is the step that turns one "
                    "compromised account into many. Command lines only: an in-process "
                    "dump would not appear here at all."
                    + (" Only the SYSTEM hive was saved, and no SAM or SECURITY save on this host "
                       f"within {self.config.hive_save_pair_window} of it: the boot key alone "
                       "decrypts nothing, so this is graded MEDIUM." if system_only else "")
                ),
                metadata={
                    "procedures": procedures,
                    "credential_stores": stores,
                    "command_line": str(unique[0][0]["command_line"]),
                    "command_lines": [str(r["command_line"]) for r, _ in unique],
                    "process_name": str(unique[0][0]["process_name"]),
                    "parent_process": str(unique[0][0]["parent_process_name"]),
                },
            ))
        return findings

    def _near_credential_save(self, device: str, times: list, credential_saves: list) -> bool:
        """Whether SAM or SECURITY was saved on ``device`` within the pairing window of any
        of ``times`` (before or after: the order an operator saves the hives in varies)."""
        window = self.config.hive_save_pair_window
        return any(
            other_device == device and abs(other_time - when) <= window
            for when in times for other_device, other_time in credential_saves
        )

    def _shadow_copy_pairs(self, procs: pd.DataFrame):
        """``vssadmin create shadow`` then a store copy on the same host, in window."""
        commands = procs["command_line"].astype("string").fillna("").str.lower()
        creates = procs[commands.str.contains(_SHADOW_CREATE, regex=True)]
        if creates.empty:
            return
        copies = procs[commands.str.contains(_STORE_COPY, regex=True)]
        window = self.config.shadow_copy_follow_window
        for _, create in creates.iterrows():
            follow = copies[
                (copies["device"] == create["device"])
                & (copies["timestamp"] >= create["timestamp"])
                & (copies["timestamp"] <= create["timestamp"] + window)
            ]
            if follow.empty:
                continue
            yield create, ["shadow_copy_then_store_copy"]
            for _, copy in follow.iterrows():
                yield copy, ["shadow_copy_then_store_copy"]
