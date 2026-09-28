<#
.SYNOPSIS
  Export Sysmon process/network events and Security logon events to flat JSON lines.

.DESCRIPTION
  Writes one JSON object per event with the event's own fields flattened next to
  Hostname, Channel, EventID, RecordNumber and TimeCreated (UTC, ISO 8601). This is the
  same flat layout the OTRF Security-Datasets use, so one ATH adapter reads both.

  Exported:
    Microsoft-Windows-Sysmon/Operational  EventID 1 (process creation), 3 (network)
    Security                              EventID 4624, 4625 (logon success, failure)

  Nothing is sent anywhere; the file stays on this machine until you copy it.
  Run from an elevated PowerShell (the Security log needs administrator rights).

.EXAMPLE
  .\export_sysmon_jsonl.ps1 -Out C:\ath-export\vm-benign-day1.jsonl -Since (Get-Date).AddHours(-8)
#>
param(
    [Parameter(Mandatory = $true)][string]$Out,
    [datetime]$Since = (Get-Date).AddDays(-1)
)

$ErrorActionPreference = "Stop"
if (Test-Path $Out) { throw "Refusing to overwrite $Out" }
$dir = Split-Path -Parent $Out
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }

$queries = @(
    @{ LogName = "Microsoft-Windows-Sysmon/Operational"; Id = 1, 3; StartTime = $Since },
    @{ LogName = "Security"; Id = 4624, 4625; StartTime = $Since }
)

$writer = [System.IO.StreamWriter]::new($Out, $false, [System.Text.UTF8Encoding]::new($false))
$count = 0
try {
    foreach ($q in $queries) {
        try { $events = Get-WinEvent -FilterHashtable $q -ErrorAction Stop }
        catch [System.Exception] {
            if ($_.Exception.Message -match "No events were found") { continue } else { throw }
        }
        foreach ($e in $events) {
            $xml = [xml]$e.ToXml()
            $record = [ordered]@{
                Hostname     = $e.MachineName
                Channel      = $e.LogName
                EventID      = $e.Id
                RecordNumber = $e.RecordId
                TimeCreated  = $e.TimeCreated.ToUniversalTime().ToString("o")
            }
            foreach ($d in $xml.Event.EventData.Data) {
                if ($d.Name) { $record[$d.Name] = [string]$d.'#text' }
            }
            $writer.WriteLine(($record | ConvertTo-Json -Compress -Depth 3))
            $count++
        }
    }
}
finally { $writer.Close() }
Write-Host "Wrote $count events to $Out"
