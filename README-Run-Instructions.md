# December 2026 Patch Tuesday – patch status check

Script: `Check-Dec2026PatchStatus.ps1`
Goes with: *Critical Security Advisory | Microsoft December 2026 Patch Tuesday* (Vairav / TekSalah)

The script is **read-only**. It installs, downloads, changes and removes nothing. It needs no extra modules and runs on Windows PowerShell 5.1 (built into Windows 10/11 and Server 2016+) or PowerShell 7.

## How to run it (end user or admin, one machine)

1. Copy `Check-Dec2026PatchStatus.ps1` to the machine, for example to `C:\Temp`.
2. Open **PowerShell** (use "Run as administrator" if you can; it also works without, with less update history).
3. Run:

```powershell
cd C:\Temp
powershell -ExecutionPolicy Bypass -File .\Check-Dec2026PatchStatus.ps1
```

`-ExecutionPolicy Bypass` applies to this one run only and changes no setting. If the file came from email or the web, you can also run `Unblock-File .\Check-Dec2026PatchStatus.ps1` first.

### Save a report

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-Dec2026PatchStatus.ps1 -CsvPath .\PatchStatus.csv -HtmlPath .\PatchStatus.html
```

### Also ask Windows Update what is still pending (optional, slower)

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-Dec2026PatchStatus.ps1 -OnlineScan
```

### Check several servers from one admin workstation

Needs PowerShell remoting (WinRM) on the targets and admin rights on them.

```powershell
.\Check-Dec2026PatchStatus.ps1 -ComputerName SRV01,SRV02,DC01 -CsvPath .\Servers.csv -HtmlPath .\Servers.html
# or from a list
.\Check-Dec2026PatchStatus.ps1 -ComputerName (Get-Content .\servers.txt) -Credential (Get-Credential) -CsvPath .\Servers.csv
```

## What the status means

| Status | Meaning | Action |
|---|---|---|
| **Patched** | The December 8, 2026 OS update is in place (build at or above the December build) and the .NET update is installed. | None. |
| **Missing** | One or more December updates are not installed. The `MissingKBs` column lists them. Also shown when the update is installed but the machine has not restarted. | Install the listed KBs through Windows Update / WSUS / Intune, then restart. |
| **Unsupported** | This Windows version is out of support and got no December 2026 update (Windows 11 23H2, Server 2012/2012 R2, Server 23H2, older). | Upgrade, or isolate the host. It stays exposed. |
| **Unknown** | The build is not in the baseline, the .NET version could not be matched, or a remote host could not be reached. | Check by hand in Settings > Windows Update or the Microsoft Security Update Guide. |

Exit code: 0 = all patched, 1 = something missing or unsupported, 2 = unknown only (useful for RMM tools).

The script also flags:
- **IIS with ASP.NET present**: CVE-2026-142748 (NemesIIS) applies. Patch .NET Framework on these servers first.
- **Exchange Server present**: CVE-2026-145693. The script cannot check the M2 mitigation; follow section 3.2 of the advisory.

## Baseline used (Microsoft release notes, December 8, 2026)

| Windows version | OS update | Patched build | .NET Framework update |
|---|---|---|---|
| Windows 11 24H2 / 25H2 / 26H2 | KB5135566 | 26100 / 26200 / 26300 .10248 | KB5137282 (24H2, 25H2), KB5137299 (26H2) |
| Windows 11 26H1 | KB5135564 | 28000.3779 | KB5137297 |
| Windows Server 2025 | KB5134635 | 26100.34029 | KB5137282 |
| Windows Server 2022 | KB5133464 | 20348.6016 | KB5137287 (4.8) / KB5137284 (4.8.1) |
| Windows Server 2019 / Windows 10 1809 LTSC | KB5134640 | 17763.9623 | KB5137290 (4.7.2) / KB5137289 (4.8) |
| Windows Server 2016 / Windows 10 1607 LTSB | KB5134786 | 14393.9782 | in KB5134786 (4.6.2–4.7.2) / KB5137295 (4.8) |
| Windows 10 22H2 (ESU) and 21H2 LTSC | KB5134642 | 19045 / 19044 .7940 | KB5137288 (4.8) / KB5137285 (4.8.1) |

Sources:
- https://support.microsoft.com/en-us/servicing/os/windows-11/2026/12/kb5135566-windows-11-24h2-25h2-26h2-security-update
- https://support.microsoft.com/en-us/servicing/os/windows-11/2026/12/kb5135564-windows-11-26h1-security-update
- https://support.microsoft.com/en-us/servicing/os/windows-server/2026/12/kb5134635-windows-server-2025-security-update
- https://support.microsoft.com/en-us/servicing/os/windows-server/2026/12/kb5133464-windows-server-2022-security-update
- https://support.microsoft.com/en-us/servicing/os/windows-10/2026/12/kb5134640-windows-10-1809-security-update
- https://support.microsoft.com/en-us/servicing/os/windows-10/2026/12/kb5134786-windows-10-1607-security-update
- https://support.microsoft.com/en-us/servicing/os/windows-10/2026/12/kb5134642-windows-10-21h2-22h2-security-update
- https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update

## Limits

- Exchange Server, SharePoint and Office updates are not checked. Azure API Management (CVE-2026-139934) and Entra Connect Sync (CVE-2026-20961) are not on the host and are out of scope.
- A later cumulative update (January 2027 onward) still counts as Patched, because it includes December's fixes. The .NET check looks for the December KB by number, so after a later .NET update it may show Missing; check the build/date in that case.
- Windows 10 22H2 receives KB5134642 only on devices enrolled in Extended Security Updates.
