# 🛡️ December 2026 Patch Tuesday: Patch Status Checker


> 🔒 **Read-only.** These tools install, download, change and remove nothing. They need no extra modules and run on Windows PowerShell 5.1 (built into Windows 10/11 and Server 2016+) or PowerShell 7.

## 📦 What's in the folder

| | File | Use it for |
|---|---|---|
| 🖱️ | `Run-PatchChecker.bat` | **Start here.** Double-click to open the checker window. |
| 🪟 | `Dec2026PatchChecker-GUI.ps1` | The window (GUI) that the .bat file opens. |
| ⌨️ | `Check-Dec2026PatchStatus.ps1` | Command-line version for admins, scripts, RMM tools and checking many servers at once. |
| 📘 | `README.md` | This guide. |

Keep the files together in one folder.

---

## 🖱️ Option 1: The checker window (for end users)

1. 📁 Copy the folder to the computer, for example to `C:\Temp\PatchCheck`.
2. 🖱️ Double-click **`Run-PatchChecker.bat`**.
   - For the fullest result, right-click it and choose **Run as administrator**. It also works without admin rights.
3. 🪟 In the window:
   - **1. Select your Windows version.** Leave **Auto-detect (recommended)** unless you know you need a specific version. The line under the list shows what this computer is.
   - ☑️ Optional: tick **Also ask Windows Update for pending updates** (slower, up to a few minutes).
   - ▶️ Click **2. Run check**.
4. 🚦 Read the coloured banner and the details list.
5. 💾 Optional: **Save CSV**, **Save HTML report** or **Copy result** to send to your IT team.

> ℹ️ If you pick a version that doesn't match the computer, the checker warns you and judges only by the KB numbers, because build numbers can't be compared across versions. Auto-detect gives the exact result.
<img width="1052" height="837" alt="image" src="https://github.com/user-attachments/assets/ec3c166c-a5bc-4461-bd33-3dd9a8328212" />

> ⚠️ If Windows says the file is blocked (downloaded from email or the web): right-click the `.ps1` and `.bat` files, choose **Properties**, tick **Unblock**, and click OK.

---

## ⌨️ Option 2: Command line (for admins)

Open **PowerShell** (as administrator if you can), go to the folder, and run:

```powershell
cd C:\Temp\PatchCheck
powershell -ExecutionPolicy Bypass -File .\Check-Dec2026PatchStatus.ps1
```

`-ExecutionPolicy Bypass` applies to this one run only and changes no setting.

💾 **Save a report**

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-Dec2026PatchStatus.ps1 -CsvPath .\PatchStatus.csv -HtmlPath .\PatchStatus.html
```

🔎 **Also ask Windows Update what is still pending** (slower)

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-Dec2026PatchStatus.ps1 -OnlineScan
```

🖥️ **Check several servers from one admin workstation** (needs PowerShell remoting / WinRM and admin rights on the targets)

```powershell
.\Check-Dec2026PatchStatus.ps1 -ComputerName SRV01,SRV02,DC01 -CsvPath .\Servers.csv -HtmlPath .\Servers.html
# or from a list
.\Check-Dec2026PatchStatus.ps1 -ComputerName (Get-Content .\servers.txt) -Credential (Get-Credential) -CsvPath .\Servers.csv
```

🔢 Exit code: `0` = all patched, `1` = something missing or unsupported, `2` = unknown only (useful for RMM tools).

---

## 🚦 What the status means

| Status | Meaning | What to do |
|---|---|---|
| ✅ **Patched** | The December 8, 2026 Windows update is in place (build at or above the December build) and the .NET update is installed. | Nothing. |
| ❌ **Missing** | One or more December updates are not installed. The missing KBs are listed. Also shown when the update is installed but the computer hasn't restarted. | Install the listed KBs through Windows Update, WSUS or Intune, then restart. |
| 🟣 **Unsupported** | This Windows version is out of support and got no December 2026 update (Windows 11 23H2, Server 2012/2012 R2, Server 23H2 or older). | Upgrade, or isolate the computer. It stays exposed. |
| ⚠️ **Unknown** | The version isn't in the list, the .NET version couldn't be matched, or a remote server couldn't be reached. | Check by hand in **Settings > Windows Update** or the Microsoft Security Update Guide. |

The checker also flags:
- 🌐 **IIS with ASP.NET present:** CVE-2026-142748 (NemesIIS) applies. Patch .NET Framework on these servers first.
- 📧 **Exchange Server present:** CVE-2026-145693. The checker can't test the M2 mitigation; follow section 3.2 of the advisory.
- 🔄 **Restart pending:** restart to finish installing updates.
<img width="1911" height="791" alt="image" src="https://github.com/user-attachments/assets/00dcac32-93a1-46f7-93d8-5811bf4c4d29" />

---

## 📋 Baseline used (Microsoft release notes, December 8, 2026)

| Windows version | OS update | Patched build | .NET Framework update |
|---|---|---|---|
| 💻 Windows 11 24H2 / 25H2 / 26H2 | KB5135566 | 26100 / 26200 / 26300 .10248 | KB5137282 (24H2, 25H2), KB5137299 (26H2) |
| 💻 Windows 11 26H1 | KB5135564 | 28000.3779 | KB5137297 |
| 🖥️ Windows Server 2025 | KB5134635 | 26100.34029 | KB5137282 |
| 🖥️ Windows Server 2022 | KB5133464 | 20348.6016 | KB5137287 (4.8) / KB5137284 (4.8.1) |
| 🖥️ Windows Server 2019 / 💻 Windows 10 1809 LTSC | KB5134640 | 17763.9623 | KB5137290 (4.7.2) / KB5137289 (4.8) |
| 🖥️ Windows Server 2016 / 💻 Windows 10 1607 LTSB | KB5134786 | 14393.9782 | in KB5134786 (4.6.2–4.7.2) / KB5137295 (4.8) |
| 💻 Windows 10 22H2 (ESU) and 21H2 LTSC | KB5134642 | 19045 / 19044 .7940 | KB5137288 (4.8) / KB5137285 (4.8.1) |
| 🟣 Windows 11 23H2, Server 2012 / 2012 R2, Server 23H2 | none | n/a | n/a |

🔗 Sources:
- https://support.microsoft.com/en-us/servicing/os/windows-11/2026/12/kb5135566-windows-11-24h2-25h2-26h2-security-update
- https://support.microsoft.com/en-us/servicing/os/windows-11/2026/12/kb5135564-windows-11-26h1-security-update
- https://support.microsoft.com/en-us/servicing/os/windows-server/2026/12/kb5134635-windows-server-2025-security-update
- https://support.microsoft.com/en-us/servicing/os/windows-server/2026/12/kb5133464-windows-server-2022-security-update
- https://support.microsoft.com/en-us/servicing/os/windows-10/2026/12/kb5134640-windows-10-1809-security-update
- https://support.microsoft.com/en-us/servicing/os/windows-10/2026/12/kb5134786-windows-10-1607-security-update
- https://support.microsoft.com/en-us/servicing/os/windows-10/2026/12/kb5134642-windows-10-21h2-22h2-security-update
- https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update

---

## 🚧 Limits

- Exchange Server, SharePoint and Office updates are not checked. Azure API Management (CVE-2026-139934) and Entra Connect Sync (CVE-2026-20961) don't run on the computer and are out of scope.
- A later cumulative update (January 2027 onward) still counts as Patched, because it includes December's fixes. The .NET check looks for the December KB by number, so after a later .NET update it may show Missing; check the update date in that case.
- Windows 10 22H2 gets KB5134642 only on devices enrolled in Extended Security Updates.
- The checker window checks only the computer it runs on. Use the command-line version for remote servers.
