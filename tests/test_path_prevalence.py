"""Where an image ran from, and how many hosts ran it: path class and per-path prevalence.

Why these tests matter
----------------------
The holdout-v1 forensic replay (docs/holdout-v1-windows-results.md) found the model judging
processes by name and version-info company, never by where the image ran from or how rare
that exact path was. Operational-v8 shows both; these tests pin the two pure pieces it
rests on:

* **path_class** never invents a location: a missing path has no class, and matching is
  case-insensitive on any drive, with user-writable locations winning over the Windows
  directory (``C:\\Windows\\Temp`` is writable).
* **path_reach** is relative: "seen on N of M hosts", where M counts only hosts with
  process telemetry, so a logon-only host cannot dilute a rare image; Windows paths
  compare case-insensitively and POSIX paths stay exact.

Every host, account and path here is invented.
"""

from __future__ import annotations

import pytest

from _builders import at, logon, proc, telemetry
from ath.agent.path_class import OTHER, PROGRAM_FILES, SYSTEM, USER_WRITABLE, path_class
from ath.environment import build_environment_model

SYS32_CMD = r"C:\Windows\System32\cmd.exe"
IMPLANT = r"C:\Users\jdoe\AppData\Roaming\updsvc\updsvc.exe"


def _estate():
    """cmd.exe from System32 on three hosts (five runs); updsvc.exe from AppData on one;
    a fourth host that only logged on."""
    rows = [proc("cmd.exe", "cmd /c ver", "explorer.exe", device=host, path=SYS32_CMD, when=at(i))
            for i, host in enumerate(("WKS-ALPHA", "WKS-ALPHA", "WKS-ALPHA", "WKS-BRAVO", "WKS-CHARLIE"))]
    rows.append(proc("updsvc.exe", "updsvc --svc", "explorer.exe", device="WKS-ALPHA", path=IMPLANT, when=at(2)))
    return telemetry(rows, logons=[logon("jdoe", "WKS-DELTA", logon_type=2, when=at(0))])


@pytest.mark.parametrize(("path", "expected"), [
    (r"C:\Users\jdoe\AppData\Roaming\x\x.exe", USER_WRITABLE),
    (r"d:\USERS\PUBLIC\x.exe", USER_WRITABLE),
    (r"C:\ProgramData\cache\x.exe", USER_WRITABLE),
    (r"C:\Windows\Temp\x.exe", USER_WRITABLE),  # writable beats the Windows directory
    (r"C:\Users\jdoe\Downloads\setup.exe", USER_WRITABLE),
    ("C:/Windows/System32/cmd.exe", SYSTEM),
    (r"E:\Windows\SysWOW64\cmd.exe", SYSTEM),
    (r"C:\Windows\explorer.exe", SYSTEM),
    (r"C:\Program Files (x86)\Vendor\app.exe", PROGRAM_FILES),
    (r"C:\Program Files\Vendor\app.exe", PROGRAM_FILES),
    (r"\\FILESRV-9\share\tool.exe", OTHER),
    (r"C:\Tools\x.exe", OTHER),
    ("/usr/bin/curl", OTHER),
    ("", ""), (None, ""), (float("nan"), ""),
])
def test_path_class_is_case_insensitive_on_any_drive_and_never_invents_a_class(path, expected):
    """A missing path has no class: 'other' would claim a location nobody recorded."""
    assert path_class(path) == expected


def test_path_reach_is_relative_to_hosts_with_process_telemetry():
    environment = build_environment_model(_estate())
    # WKS-DELTA only logged on; it cannot have recorded an image, so it is not in M.
    assert "WKS-DELTA" in environment.hosts and environment.process_hosts == 3
    implant = environment.path_reach(IMPLANT)
    assert (implant.host_count, implant.total_hosts, implant.render()) == (1, 3, "seen on 1 of 3 hosts")
    assert implant.first_seen is not None and "first" in implant.render(detail=True)
    cmd = environment.path_reach(SYS32_CMD.upper())  # Windows paths compare case-insensitively
    assert (cmd.host_count, cmd.fraction, cmd.executions) == (3, 1.0, 5)
    assert environment.path_reach("") is None and environment.path_reach(r"C:\never\ran.exe") is None


def test_posix_image_paths_stay_case_sensitive():
    corpus = telemetry([proc("tool", "tool", "sh", path="/opt/Tool", device="LNX-1"),
                        proc("tool", "tool", "sh", path="/opt/tool", device="LNX-2")])
    environment = build_environment_model(corpus)
    assert environment.path_reach("/opt/Tool").host_count == 1
    assert environment.path_reach("/opt/tool").hosts == ("LNX-2",)


def test_the_serialised_environment_is_unchanged_by_path_prevalence():
    """Reports and freezes embed EnvironmentModel.to_dict(); the new view must not enter it."""
    serialised = build_environment_model(_estate()).to_dict()
    assert "image_paths" not in serialised and "process_hosts" not in serialised
