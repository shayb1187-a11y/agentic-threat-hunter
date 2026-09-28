# Recording benign Windows telemetry for holdout-v2

Holdout-v2 takes its attacks from OTRF Security-Datasets (the APT29 evaluation). OTRF has no real benign recordings. Its only same-lab benign activity is quiet system noise, and a quiet-versus-busy difference could give the label away. This guide records **ordinary Windows use** on a virtual machine so that holdout-v2 has benign cases that look like real work.

**Recording should be done without looking at ATH's prompts or results.** Record what a normal user and administrator do, not what you think the model will find easy or hard.

## 1. The VM
- Use a Windows 10/11 VM (Hyper-V, VirtualBox or VMware) with a normal local user account. Add a second, administrator account for the admin tasks.
- Choose a neutral host name such as `WS-01` and neutral user names. The names are aliased in the bundle anyway, but avoid words like "test", "lab", "attack" or "benign".
- Install **Sysmon** from Microsoft Sysinternals (https://learn.microsoft.com/sysinternals/downloads/sysmon) with a widely used public configuration, e.g. SwiftOnSecurity `sysmon-config` or Olaf Hartong's `sysmon-modular` default. Record which config and version you used.

  ```powershell
  sysmon64.exe -accepteula -i sysmonconfig-export.xml
  ```

- Make sure process creation (Event ID 1) and network connection (Event ID 3) are enabled in the config. Enable Security logon auditing if it is not already on.

## 2. What to do: ordinary work, spread over one or more sessions of 1–3 hours

| Area | Examples |
| --- | --- |
| Browsing and documents | Browse a few sites, download and open a PDF, edit Office or LibreOffice documents, open archives |
| Per-user software | Install or update something that installs into your user profile: Teams, Zoom, VS Code (user installer), a browser update, OneDrive sync |
| Portable tools | Run a portable tool from `Downloads` (e.g. a Sysinternals tool such as Process Explorer, 7-Zip portable) |
| Admin work (admin account) | `ipconfig /all`, `whoami /groups`, `net user`, `tasklist`, `sc query`, `schtasks /query`, a PowerShell script that lists services or cleans temp files, `winget`/`msiexec` installs, Windows Update |
| Developer work | `git clone`, `python -m venv`, `pip install`, running a script, `ssh` to another machine you own |
| Scheduled and background | Leave the VM idle for a while so scheduled tasks and updaters run |

Include activities that *look* suspicious but are normal:
- tools in user-writable folders;
- admin commands;
- installers that create autoruns.

Those are the benign look-alikes the new rules and guard must not accuse.

## 3. Optional but recommended: a few attacks in the same VM
If the VM contributes only benign cases, it becomes a benign-only source, and "which environment is this?" could predict the label. The holdout-v2 source check caps that, but the result is much stronger if the VM also carries a few malicious cases.

Run a handful of **public Atomic Red Team tests** (https://github.com/redcanaryco/atomic-red-team) with the official `Invoke-AtomicTest`, in a separate session:
- Pick tests from different tactics, e.g. discovery, credential access, persistence (Run key / scheduled task) and defense evasion.
- Write down each test ID and the start and end time. That note is the label source.
- Run them on the isolated VM only, then restore a snapshot afterwards.

## 4. Export
Run the export from an elevated PowerShell on the VM:

```powershell
.\scripts\export_sysmon_jsonl.ps1 -Out C:\ath-export\ws01-session1.jsonl -Since (Get-Date).AddHours(-4)
```

Copy the `.jsonl` file(s) and your notes to the host. Keep them outside the repository, under `data/external/vm/`, which is git-ignored. Record:
- the date and duration of each session;
- the Sysmon version and config;
- the Windows version;
- for any Atomic tests: the IDs and times.

### Layout and `labels.json` (read by `scripts/build_holdout_v2.py`)

One directory per VM. The directory name becomes the source id `vm-<name>`:

```
data/external/vm/<name>/
  sessions/<session>.jsonl     one file per recording session, from export_sysmon_jsonl.ps1
  labels.json                  your notes, beside (not inside) sessions/
```

`labels.json` must list **every** session file. A session of ordinary use says
`"attack_activity": false` and lists no attacks. A session with Atomic tests says `true`
and lists each test. Times are UTC with a `Z`; `anchor_contains` is a piece of the image
path or command line of the test's first process, so the builder can find the seed.

```json
{
  "format": "ath-vm-labels-v1",
  "sessions": {
    "ws01-session1.jsonl": {"attack_activity": false, "notes": "2h ordinary use: browsing, Office, admin tasks"},
    "ws01-session3.jsonl": {"attack_activity": true, "notes": "Atomic tests, snapshot restored after",
      "attacks": [{"test_id": "T1003.001-2", "technique": "T1003.001", "host": "WS-01",
                   "start": "2026-10-01T09:14:00Z", "end": "2026-10-01T09:16:30Z",
                   "anchor_contains": "procdump"}]}
  }
}
```

The builder refuses to write a FINAL holdout-v2 spec until the recordings and a complete
`labels.json` exist. Until then it writes a clearly named DRAFT spec and manifest
(`"final": false`) that say exactly what is missing. Benign VM cases are drawn only from
sessions marked `false`; their label source reads "no attack activity recorded in this
session per the recorder's notes".

## 5. What happens next
- The holdout-v2 builder loads the recordings through the same flat-JSON adapter used for OTRF, aliases host and user names, and runs the source-confounding check and the metadata leak lint.
- Benign seeds are drawn by a seeded sampler, and the planned counts are fixed in the pre-registration before any model run.
- Nothing recorded here is committed. Only aggregate counts and case keys appear in the repository.
