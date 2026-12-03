# App Control for Business (WDAC) — GPO Deployment: Audit → Screen → Enforce

> [!TIP]
> **One of two deployment paths in this repo.** This guide rolls the policy out to an **OU of PAWs** with Group Policy. To configure **one device** without a GPO, use the **[standalone deployment](../standalone/README.md)** instead. Not sure which? See the [repo README](../README.md#choose-your-deployment). The policy both start from is in [`../policy/`](../policy/).

> [!NOTE]
> This guide deploys **one App Control base policy** (multiple-policy format, unsigned) to every Windows 11 Enterprise computer in an OU with **two GPOs**: one puts the OU in **Audit** mode, the other in **Enforce** mode, and only one link is enabled at a time. The same policy kit serves every enclave (domain and OU) whose PAWs come from the same image. Each enclave first runs the policy in **Audit**. Its reference PAW then **screens the audit events** and turns them into rules, round after round, until nothing is left to allow. Only then does it build and publish the **Enforce** package, which carries exactly the screened rules. Endpoints deploy the policy themselves with `CiTool.exe` from a GPO **startup script** and a recurring **scheduled task**, and they never downgrade. Every step has a script, a Y/N gate before it changes anything, and a PASS / WARN / FAIL report.

> [!IMPORTANT]
> **Why a script inside a GPO, and not the built-in setting?** Microsoft: *"Group Policy-based deployment of App Control for Business policies only supports single-policy format."* The built-in *Deploy App Control for Business* setting writes a legacy `SiPolicy.p7b`. Multiple-policy `{GUID}.cip` files must be deployed with `CiTool --update-policy` (Windows 11 22H2+). These GPOs carry the `.cip`, a manifest and the deployment script in their own SYSVOL folder, and run it as SYSTEM.

> [!TIP]
> **Step-by-step how-to:** [`docs/WDAC-GPO-Audit-to-Enforce-HowTo.html`](docs/WDAC-GPO-Audit-to-Enforce-HowTo.html) walks an admin from the policy kit through the Audit rounds and the `5_1` screening to the **Enforce GPO linked and enabled**, with what each step should print and a sign-off checklist for **Microsoft Windows PAW STIG V-243450 (WPAW-00-001050) and V-243451 (WPAW-00-001060)**. GitHub shows HTML files as source: clone the repo (or download the file) and open it in a browser; the diagrams show when the page sits next to `images/`.

---

## Contents

1. [Overview](#1-overview)
2. [Prerequisites](#2-prerequisites)
3. [Settings and the Policy Kit](#3-settings-and-the-policy-kit)
4. [Run Order](#4-run-order)
5. [Step 0 — Pre-Flight](#5-step-0--pre-flight)
6. [Step 1 — Build a Package](#6-step-1--build-a-package)
7. [Steps 2 and 4 — Publish and Validate a GPO](#7-steps-2-and-4--publish-and-validate-a-gpo)
8. [Steps 3 and 5 — The Audit Round](#8-steps-3-and-5--the-audit-round)
9. [Step 5_1 — Screen the Audit Events](#9-step-5_1--screen-the-audit-events)
10. [Enforce](#10-enforce)
11. [Ongoing Operations](#11-ongoing-operations)
12. [Rollback and Removal (Step 6)](#12-rollback-and-removal-step-6)
13. [Proving It](#13-proving-it)
14. [Troubleshooting](#14-troubleshooting)
- [Appendix A — Script Parameters](#appendix-a--script-parameters)
- [Appendix B — What the GPOs Contain](#appendix-b--what-the-gpos-contain)
- [Appendix C — Endpoint Artifacts and Event IDs](#appendix-c--endpoint-artifacts-and-event-ids)
- [Appendix D — Files on the Reference PAW](#appendix-d--files-on-the-reference-paw)

---

## 1. Overview

### 1.1 Architecture

![WDAC multi-policy GPO deployment: a reference PAW builds one package at a time from the shared policy kit and publishes it to the Audit or the Enforce GPO in SYSVOL; both GPOs are linked to the target OU with exactly one link enabled; Windows 11 endpoints run Deploy-WDACPolicy.ps1 as SYSTEM from the startup script and a scheduled task, verify the SHA-256 hash, raise the CodeIntegrity log and deploy the {GUID}.cip with CiTool only when the version is higher; in Audit the reference PAW screens its 3076 events with 5_1 until clean, and only then is the Enforce package built from the same rules](images/WDAC-GPO-Architecture.png)

<sub>Source: [`images/WDAC-GPO-Architecture.svg`](images/WDAC-GPO-Architecture.svg) · 1600 × 1844, generated from [`images/WDAC-GPO-Architecture.spec.json`](images/WDAC-GPO-Architecture.spec.json). The PNG is rendered from the SVG at 2x: edit the spec, regenerate the SVG, re-render the PNG, and keep all three.</sub>

### 1.2 The Flow

| Stage | Steps | What happens |
|---|---|---|
| **Prepare** | `0` | The kit is in `C:\WDAC\Source`; rights, OU, SYSVOL, log size and the next version are checked. Nothing changes. |
| **Audit round** | `1 -Mode Audit` → `2 -Mode Audit` → `4` → `3 -Mode Audit` → `5` | The Audit package goes to the OU. Endpoints log what the policy **would** block (Event 3076) and block nothing. |
| **Screen** | reboot the reference PAW, use every application → `5_1` | `5_1` reads the 3076 events since the last boot. Files left to allow become rules in `Base-Audit-Merged.xml`; publish them as the **next Audit round** and screen again. When nothing is left, `5_1` reports **CLEAN** and writes `Base-Enforce.xml`. |
| **Enforce** | `1 -Mode Enforce` → `2 -Mode Enforce` → `4` → `3 -Mode Enforce` → `5` | The Enforce package carries exactly the screened rules, with Audit Mode OFF. Every file it doesn't allow is **blocked**. |
| **Prove** | `7` on each PAW, then reboot and `7` again | `7_DISA_STIG_CHECK.ps1` reports **V-243450 and V-243451: `2 / 2`, both PASS**, and the policies that produce them. |

Microsoft's guidance is the same: *"All App Control for Business policy changes should be deployed in audit mode before proceeding to enforcement."* Step 1 enforces it: an Enforce build without a CLEAN screening of the published Audit version stops at a yellow Y/N prompt (§6.2).

### 1.3 Rules That Keep It Safe

| Rule | Consequence |
|---|---|
| Both GPOs carry the **same policy GUID** | The Enforce policy **replaces** the Audit policy in place. No second base policy, so no intersection. |
| **Enforce version > the published Audit version** | Audit → Enforce is a link switch, with **no reboot**. Steps 1, 2 and 3 refuse an Enforce package that isn't higher. |
| The endpoint script **never downgrades** | Going back from Enforce to Audit needs a new, higher Audit package (§11.2). |
| Both GPOs are linked to the OU; **only one link is enabled** | `3_GPO_set_mode.ps1` disables before it enables; step 4 fails if both are on. |
| **Disabling or deleting a GPO never removes the policy** from a device | Removal is an explicit step (`6_GPO_rollback.ps1 -Action RemovePolicy`). |
| Each build enables **option 18** | The package copy gets option 18 even if the source lacks it. Option 3 selects Audit or Enforce; all other source options stay unchanged. Screen a published Audit revision with option 18 before building Enforce. |
| The Enforce rules **are** the screened Audit rules | Step 1 compares them by content with the published Audit package before it compiles. |

### 1.4 Versions

Versions are date-based: **`YYYY.MM.DD.N`**. The date is the local date of the build and **N** restarts at 1 each day, so today's builds are `2026.12.1.1`, `2026.12.1.2`, … and tomorrow starts at `2026.12.2.1`. Windows compares the parts in order, so the date outranks the counter. Each run of step 1 builds **one** package with **one** version, never below the highest version already known for this GUID: the source XML, this computer's active policy, every earlier package, and the packages **published in both GPOs**. Any reference PAW therefore produces a version the endpoints accept. CiTool shows 1 December as `2026.12.1.1`, with no leading zeros. The helper is `scripts\WDAC-Version.ps1`.

---

## 2. Prerequisites

| Where | Requirement |
|---|---|
| **Reference PAW** | A domain-joined PAW **in the target OU**, from the same image as the endpoints. Windows 11 Enterprise **24H2 or later** (tested on 25H2) with **RSAT Group Policy + AD** (`dism.exe /Online /Add-Capability /CapabilityName:Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0 /CapabilityName:Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0`) and ConfigCI (inbox). It builds and publishes the packages, and it is the device whose audit events `5_1` screens, so it must run the published Audit package like every other endpoint. |
| **Policy kit** | [`policy/`](../policy/) copied into `C:\WDAC\Source` (§3.2). |
| **Rights** | **Domain Admins**, or **Group Policy Creator Owners** plus *Link GPOs* permission on the target OU. |
| **Endpoints** | Windows 11 Enterprise **24H2 or later** (tested on 25H2; `CiTool.exe` exists since 22H2, but 22H2 / 23H2 are untested), domain-joined, **in the target OU**. Read access to SYSVOL is the default. WinRM only for remote validation. |
| **Scope** | Windows client editions only. The endpoint script **skips** servers and domain controllers (`ProductType ≠ 1`). |
| **Managed installer** | Option 13 is ON in the policy. Designate MECM as the managed installer with `CCMSetup.exe MANAGEDINSTALLER=1`; see `C:\WDAC\config\README.md` §2. The GPOs don't configure AppLocker. |
| **Scripts** | Copy this folder to `C:\WDAC\GPO\` on the reference PAW. If blocked: `Get-ChildItem C:\WDAC\GPO -Recurse \| Unblock-File`. Run every script **elevated**, in PowerShell 7 **or** Windows PowerShell 5.1. `5_1` starts its ConfigCI worker in Windows PowerShell 5.1 either way. |

> [!WARNING]
> Keep target computers out of the scope of any GPO that uses the legacy *Deploy App Control for Business* (`SiPolicy.p7b`) setting. A legacy single policy and this multiple-policy base policy would both be active, and they **intersect**: files would need to pass both. The same is true for any other custom base policy: step 0 and the endpoint script (Event 2002) report one.

---

## 3. Settings and the Policy Kit

### 3.1 Settings

Edit **`C:\WDAC\GPO\scripts\GPO-Settings.psd1`** once per enclave. Any script parameter with the same name overrides it. The repo copy leaves `TargetOU` and both GPO names empty, so they come from the OU of the computer you run the scripts on: run them on the reference PAW in the target OU and nothing needs editing.

| Setting | Default | Meaning |
|---|---|---|
| `TargetOU` | `''` | Distinguished name of the target OU. **Empty = the OU of the computer running the scripts**, read from its computer account on the PDC emulator of its own domain. It must be an OU of that domain; one from another domain, or a container such as `CN=Computers`, stops every step with nothing changed. |
| `AuditGpoName` | `''` | Audit GPO name. **Empty = `<OU name> - AppControl Audit`.** A name set here, or with `-AuditGpoName`, wins. |
| `EnforceGpoName` | `''` | Enforce GPO name. **Empty = `<OU name> - AppControl Enforce`.** It must differ from the Audit name. |
| `PolicyNamePrefix` | `PAW-WDAC-GPO` | Friendly name stamped into the packages, e.g. `PAW-WDAC-GPO-Enforce` in CiTool and Event 3099 |
| `TaskIntervalHours` | `4` | The endpoint task re-runs every N hours. It also runs about 1 minute after Group Policy (re)creates it. |
| `CILogSizeMB` | `500` | Minimum size of the `Microsoft-Windows-CodeIntegrity/Operational` log (20 – 10240). Written into every package; the endpoint script raises the log to it and never lowers it, so a boot's worth of 3076 events survives until `5_1` reads it. |
| `WdacRoot` | `C:\WDAC` | The reference PAW's working folders: `Source\` holds the kit and the files `5_1` writes |
| `GpoRoot` | `C:\WDAC\GPO` | Scripts, `Packages\`, `Harvest\`, `Logs\` |

The target OU comes from the first of these that is set: **`-TargetOU`** on the command line, then **`TargetOU` in `GPO-Settings.psd1`**, then **the OU of this computer**. Steps 0, 2, 3 and 5_1 print the OU with its source, and steps 2 and 3 show it again in the yellow Y/N prompt, so check it there before you answer **Y**. `-TargetOU` works with or without quotes; quote it when an OU name contains a space. The GPO names follow the same rule. Because they follow the OU, run every step with the same settings and target OU; to keep the names fixed, set them in `GPO-Settings.psd1`.

### 3.2 One Policy Kit, Four Enclaves

The policy holds rules, options and one GUID. It names no domain, OU, computer or user, so one base policy serves every enclave whose PAWs come from the same image. **All enclaves start from the same `Base-Audit.xml`. Each enclave screens its own audit events and builds its own `Base-Enforce.xml`.** No supplemental policy and no signing step are needed.

| Kit file ([`policy/`](../policy/)) | What it is |
|---|---|
| `Base-Audit.xml` | The common base: Microsoft's recommended driver and user-mode block rules, the allow rules for the shared tooling, Audit Mode ON. Step 1 builds the first Audit package from it. |
| `PolicyGuid.txt` | `{352CC1A2-5D94-4B47-890E-122AB8C73BAF}`, the same in every enclave. Step 1 stops when a source XML carries another GUID. |
| `SHA256SUMS.txt` | SHA-256 of the two files. Steps 0 and 1 report whether `C:\WDAC\Source\Base-Audit.xml` is still the kit's file. |

**In each enclave:**

1. On the reference PAW, copy the scripts to `C:\WDAC\GPO\scripts` and the kit to `C:\WDAC\Source`, then check the hashes:

   ```powershell
   Get-Content C:\WDAC\Source\SHA256SUMS.txt | ForEach-Object {
       $Hash, $File = $_ -split '\s+', 2
       '{0}  {1}' -f $(if ((Get-FileHash -LiteralPath "C:\WDAC\Source\$File").Hash -eq $Hash) { 'OK  ' } else { 'FAIL' }), $File
   }
   ```

2. Edit `GPO-Settings.psd1` for that enclave only if the reference PAW is **not** in the target OU (set `TargetOU`) or you want fixed GPO names. The scripts read the domain, its PDC emulator and SYSVOL from Active Directory at run time.
3. Run the flow (§4).

> [!WARNING]
> **Option 18 is ON in the kit and in every new base package.** `Disabled:Runtime FilePath Rule Protection` turns off the runtime ACL check for FilePath rules. Before rollout, verify that only trusted administrators can modify any allowed path, including subfolders covered by wildcards. Steps 0 and 5 report writable locations as **WARN**, not a deployment block. On the lab image, `C:\admin` (rule `%OSDRIVE%\admin\*`) inherited *Authenticated Users: Modify* from `C:\`. Remove standard-user write access in the image and verify effective access, or replace the wildcard with publisher or hash rules. A passing STIG check does not resolve a FilePath ACL warning.

**Guards that keep it portable:**

| Guard | Steps | What it stops |
|---|---|---|
| OU in this domain | 0, 2 – 6 | A `TargetOU` from another domain, such as a settings file copied between enclaves: *"STOP: target OU … is not in domain …"*. A container such as `CN=Computers` stops the same way: *"… is not an organizational unit"*. |
| Portability gate | 0, 1, 5_1 | A FilePath rule under a named user profile (`C:\Users\<name>\…`): **FAIL**, nothing compiled or written. It would allow files for one user only and carry that user's name into every enclave. The FAIL row prints the `Remove-CIPolicyRule` fix. A user profile only in rule text is a **WARN**; `5_1` replaces it with `%USERPROFILE%` itself. |
| Kit hash | 0, 1 | A `Base-Audit.xml` that differs from `SHA256SUMS.txt`: **WARN** (every enclave must start from the same base). |
| FilePath rule folders | 0 (reference PAW), 5 (each endpoint) | A rule folder standard users can write to, or that doesn't exist: **WARN**. The wording follows option 18 (the rule is honored, or ignored). |

Some things differ per enclave by design: each enclave's step 1 picks the next version above what *that* enclave knows, each enclave's `Base-Audit-Merged.xml` and `Base-Enforce.xml` hold the rules of *its* screening, and `manifest.json` (`BuiltBy`, `BuiltOn`) records whoever ran the build there. Built from the same source on the same day, the `.cip` files are byte-identical across enclaves.

---

## 4. Run Order

All scripts are in `C:\WDAC\GPO\scripts\`. Each one writes a transcript and a PASS / WARN / FAIL CSV to `C:\WDAC\GPO\Logs\`, and stops with `STOP:` on any failure.

> [!IMPORTANT]
> **Steps 2, 3, 5_1 and 6 ask before they change anything, and step 1 asks before it builds an Enforce package without a CLEAN screening.** Each prints in **yellow** what is about to change, then waits for `Continue? [Y/N]`. **N**, or no valid answer after three tries, stops the script with nothing changed and a `FAIL` row. **For unattended runs, add `-NoConfirm`;** a non-interactive session without it stops before changing anything. Step 6 also takes `-WhatIf`. On the endpoints the GPO already runs `Deploy-WDACPolicy.ps1 -NoConfirm`, because SYSTEM has no console; step 4 fails a GPO whose startup script or task lacks it.

| # | Script | Changes | Success looks like |
|:---:|---|---|---|
| 0 | `0_GPO_pre-flight.ps1` | nothing (read-only) | `GPO pre-flight: PASSED` |
| 1 | `1_GPO_build_packages.ps1 -Mode Audit` | local files in `Packages\<stamp>\` | `Package build (Audit): PASSED` |
| 2 | `2_GPO_create_gpos.ps1 -Mode Audit` | creates / updates the Audit GPO; links it **disabled** the first time (asks first) | `GPO create / update: PASSED` |
| 4 | `4_GPO_validate_gpos.ps1 -Mode Audit` | nothing | `GPO validation (Audit): PASSED` |
| 3 | `3_GPO_set_mode.ps1 -Mode Audit` | enables the Audit link (asks first) | `Set mode Audit: PASSED` |
| 5 | `5_GPO_validate_endpoint.ps1` | nothing | `Endpoint validation (Audit): PASSED`; UMCI 1 |
| 5_1 | `5_1_GPO_harvest_audit_events.ps1` | `C:\WDAC\Source\Base-Audit-Merged.xml` **or** `Base-Enforce.xml` (asks first) | *RULES BUILT* → next Audit round · *CLEAN* → Enforce |
| 1 | `1_GPO_build_packages.ps1 -Mode Enforce` | local files in `Packages\<stamp>\` | `Package build (Enforce): PASSED`; *Audit before Enforce* OK |
| 2 | `2_GPO_create_gpos.ps1 -Mode Enforce` | creates / updates the Enforce GPO (asks first) | `GPO create / update: PASSED` |
| 4 | `4_GPO_validate_gpos.ps1` | nothing | `GPO validation: PASSED`; Audit < Enforce |
| 3 | `3_GPO_set_mode.ps1 -Mode Enforce` | switches to the Enforce link (asks first) | `Set mode Enforce: PASSED` |
| 5 | `5_GPO_validate_endpoint.ps1 -BlockTestPattern <regex>` | nothing | `Endpoint validation (Enforce): PASSED`; **STIG 2 / 2** |
| **7** | **`7_DISA_STIG_CHECK.ps1`**, on each PAW you prove (elevated), and again after a reboot | nothing | **`RESULT   2 / 2 = ENFORCING / ENFORCING   V-243450 PASS   V-243451 PASS`**: the STIG evidence for this whole effort |
| 6 | `6_GPO_rollback.ps1 -Action …` | rollback / removal (asks first) | as stated |

> [!IMPORTANT]
> **`7_DISA_STIG_CHECK.ps1` is the result this solution exists for.** It reads `Win32_DeviceGuard` on the PAW it runs on and reports the two Microsoft Windows PAW STIG checks, **V-243450 (WPAW-00-001050)** kernel mode and **V-243451 (WPAW-00-001060)** user mode, with the App Control policies that produce each value. Run it at any stage. During the Audit rounds it shows the expected `2 / 1` (or `1 / 1`); after Enforce it must show `2 / 2`. It is one self-contained, read-only file, so copy it to any PAW and run it there. To keep the report as evidence, run it inside a transcript: `Start-Transcript ".\STIG-$env:COMPUTERNAME.log"; .\7_DISA_STIG_CHECK.ps1; Stop-Transcript`.

**Quick start (one enclave):**

```powershell
Set-Location C:\WDAC\GPO\scripts
.\0_GPO_pre-flight.ps1
# --- Audit round
.\1_GPO_build_packages.ps1 -Mode Audit
.\2_GPO_create_gpos.ps1 -Mode Audit
.\4_GPO_validate_gpos.ps1 -Mode Audit
.\3_GPO_set_mode.ps1 -Mode Audit -GpUpdate      # -GpUpdate refreshes this PAW now
.\5_GPO_validate_endpoint.ps1                    # this PAW runs the Audit package?
#   >>> reboot this PAW, use every application, then:
.\5_1_GPO_harvest_audit_events.ps1
#   RULES BUILT -> repeat the Audit round (1, 2, 4 -Mode Audit), reboot, use every app, 5_1 again
#   CLEAN       -> enforce:
.\1_GPO_build_packages.ps1 -Mode Enforce
.\2_GPO_create_gpos.ps1 -Mode Enforce
.\4_GPO_validate_gpos.ps1
.\3_GPO_set_mode.ps1 -Mode Enforce
Start-Process wsl.exe                            # on a PAW: the known-block test (the kit denies WSL) - must fail
.\5_GPO_validate_endpoint.ps1 -ComputerName PAW01, PAW02 -BlockTestPattern 'wsl\.exe'
# --- prove it: on each PAW, elevated (and again after a reboot)
.\7_DISA_STIG_CHECK.ps1                          # RESULT 2 / 2 = ENFORCING / ENFORCING
```

---

## 5. Step 0 — Pre-Flight

```powershell
.\0_GPO_pre-flight.ps1                          # optional: -TargetOU 'OU=...,DC=...'
```

| Check | Expect |
|---|---|
| Session, domain membership, GroupPolicy / ActiveDirectory / ConfigCI modules, rights | OK |
| Domain, PDC emulator, **SYSVOL on every DC** | reachable |
| Target OU (**must be in this domain**) and **every member**, with OS | Windows client editions; anything else is WARN (the endpoint script skips it) |
| GPO names and whether the two GPOs exist | "will create" or "will UPDATE" |
| `Base-Audit.xml`: GUID = `PolicyGuid.txt`, base policy, Audit Mode, **kit hash**, Option 13 | OK |
| `Base-Audit.xml` portability | OK. FAIL prints the `Remove-CIPolicyRule` fix. |
| FilePath rule folders on this PAW (same image as the endpoints) | `N of N rule folder(s) admin-only - option 18 present: …`. A missing or user-writable folder is a WARN. |
| `Base-Audit-Merged.xml`, `Base-Enforce.xml`, last harvest | reported (written later by `5_1`); a file of another policy GUID is a WARN |
| Published Audit / Enforce packages | version and GUID, or *none yet*. Another GUID than `PolicyGuid.txt` is a **FAIL**: step 2 would refuse to publish (§11.4). |
| Next package version | e.g. *"2026.12.1.2 - today …; highest known v2026.12.1.1 (source XML, this device's active policy, earlier packages, 0 published GPO payload(s))"* |
| This PAW's active policy | a published package version, or WARN; any **other** active base policy is a WARN (it intersects) |
| STIG | `2 / 2` once enforced; WARN while the PAW runs Audit (expected during the screening rounds) |
| CodeIntegrity log size | at least `CILogSizeMB`, else WARN (the endpoint script raises it when the first package arrives) |
| `CiTool.exe` / build | build ≥ 22621 |

---

## 6. Step 1 — Build a Package

```powershell
.\1_GPO_build_packages.ps1 -Mode Audit                         # source chosen automatically (6.1)
.\1_GPO_build_packages.ps1 -Mode Enforce                       # from C:\WDAC\Source\Base-Enforce.xml (6.2)
.\1_GPO_build_packages.ps1 -Mode Audit -Version 2026.12.1.10   # an explicit version (must be above every known one)
.\1_GPO_build_packages.ps1 -Mode Audit -SupplementalXml 'C:\WDAC\Source\Supp-LOB.xml'   # ship a supplemental unchanged
```

Each run builds **one** package. `-Mode` is required.

### 6.1 Audit: Which Source

1. `-AuditXml <file>`, if given;
2. else `C:\WDAC\Source\Base-Audit-Merged.xml`, **if a harvest record on this PAW produced it** (its SHA-256 is in a `Harvest\<stamp>\harvest.json`). A `Base-Audit-Merged.xml` that no harvest produced is a WARN and is not used;
3. else the kit's `Base-Audit.xml` (with the kit-hash row).

When an Audit package is already published, step 1 compares the new source with it by content: a source that drops rules of the published Audit is a **WARN** (*"devices will allow less than they did"*).

### 6.2 Enforce: Audit Before Enforce

The source is `-EnforceXml` or `C:\WDAC\Source\Base-Enforce.xml`, which `5_1` writes after a CLEAN screening. Missing: **STOP** with the hint to screen first. Then step 1 checks that a screened Audit policy stands behind it:

| Check | Problem when … |
|---|---|
| Published Audit | no Audit package is published, or it is another policy GUID |
| Screened | no harvest record, the last harvest screened another Audit version, or it was not **CLEAN** |
| Same rules | the Enforce source differs from the published Audit package's rules (compared by content), or that package's XML is not on this PAW |

The problems in the table produce a yellow **WARN** and a **Y/N prompt** (*"build an ENFORCE package WITHOUT a screened Audit policy"*). Answer **N** and complete screening. The script records any override in `AuditCheck.Confirmed`. **If the published Audit package for this GUID lacks option 18, the build stops outright:** build, publish, and screen a new Audit revision with option 18 first. The Enforce version must also be **above the published Audit version**.

### 6.3 Gate and Output

Before anything compiles, the package copy gets option 18 enabled, option 3 set (Audit) or removed (Enforce), the name `<prefix>-<Mode>`, the ID `GPO-<MODE>-<version>`, and its version. The source XML is not changed. Then the gate checks:

- the GUID equals `PolicyGuid.txt` and the policy is a base policy;
- the package enables option 18 and sets `Enabled:Audit Mode` for the requested mode; all other source options stay unchanged. An Enforce package's options must equal the published Audit's minus Audit Mode;
- `<EKUs>`, `<FileRules>`, `<Signers>`, `<SigningScenarios>`, `<UpdatePolicySigners>` and `<CiSigners>` are **byte-identical** to the source;
- **portability** of the policy and every `-SupplementalXml`.

A row also says what option 18 means for the policy's FilePath rules. The output goes to `C:\WDAC\GPO\Packages\<stamp>\<Mode>\`: `{GUID}.cip`, `manifest.json` and a copy of `Deploy-WDACPolicy.ps1`. `Packages\latest-<Mode>.txt` points to it. `Packages\<stamp>\xml\` (never published) keeps the exact XML behind the `.cip` (`<prefix>-<Mode>_v<version>.xml`) and a copy of the source; the manifest records its path and SHA-256 (`PolicyXml`), and `5_1` merges new rules into exactly that XML.

> [!TIP]
> Machine-specific exceptions for one device don't belong in the OU-wide packages. Deploy those as a local supplemental policy on that device.

---

## 7. Steps 2 and 4 — Publish and Validate a GPO

```powershell
.\2_GPO_create_gpos.ps1 -Mode Audit             # uses Packages\latest-Audit.txt; -PackagePath <folder> to pick one
.\4_GPO_validate_gpos.ps1 -Mode Audit           # -Mode Enforce, or no -Mode for both
```

**Step 2** publishes the package of one mode. It checks the manifest and every hash first, refuses an Enforce package that isn't above the published Audit, and warns when a new Audit package is not below the published Enforce (devices running Enforce would ignore it until the Enforce package is rebuilt). Before anything changes it shows the target OU, the GPO and whether its link is enabled, and asks Y/N. It then **creates** the GPO if missing and **updates** it otherwise:

| Action | Detail |
|---|---|
| GPO status | `UserSettingsDisabled` |
| Registry setting | *Always wait for the network at computer startup and logon* = Enabled, so the startup script has network |
| Payload | Copied to `\\<PDC>\SYSVOL\<domain>\Policies\{GPO}\Machine\Scripts\Startup\WDAC\`, replacing any earlier payload |
| Startup script | `scripts.ini`: `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "\\<domain>\SysVol\<domain>\Policies\{GPO}\Machine\Scripts\Startup\WDAC\Deploy-WDACPolicy.ps1" -Mode <Mode> -NoConfirm` |
| GPP scheduled task | `WDAC-GPO-Deploy-<Mode>`: SYSTEM; runs at task creation (+1 min) and every `TaskIntervalHours`; *Replace*; **removed when the GPO no longer applies** |
| Extensions and version | Client-side extensions registered in AD; computer version raised in AD and `GPT.INI` |
| Link | Linked to the target OU **disabled** the first time; an existing link is left as is |

**Step 4** checks, for each GPO it is asked about: status, AD = SYSVOL version, extensions, security filtering, *wait for network*, the payload and its hashes on **every DC**, the manifest mode, and the `scripts.ini` and `ScheduledTasks.xml` contents. With `-Mode`, a missing GPO of that mode FAILS; without it, a GPO not published yet is OK. When both are published it checks that they carry the **same GUID** and that **Enforce is above Audit**. That order is a **WARN** between screening rounds (a new Audit round sits above the last Enforce package) and a **FAIL** only while the Enforce link is enabled. It always reports the **active mode for the OU** (`None` / `Audit` / `Enforce`) and FAILS if both links are enabled.

> [!NOTE]
> GPMC shows both GPOs normally: *Scripts → Startup* and *Preferences → Scheduled Tasks*. The *Always wait for the network* value may appear under *Extra Registry Settings* if your central store has no `Logon.admx`. It still applies.

---

## 8. Steps 3 and 5 — The Audit Round

```powershell
.\3_GPO_set_mode.ps1 -Mode Audit                # on the reference PAW add -GpUpdate
.\5_GPO_validate_endpoint.ps1                   # this computer, locally (never WinRM)
.\5_GPO_validate_endpoint.ps1 -ComputerName PAW01, PAW02      # other computers, over WinRM
```

Step 3 needs only the GPO of the requested mode to exist, links a published GPO that isn't linked yet, and disables before it enables. Endpoints pick the change up at their next background refresh (90 ± 30 minutes), at the next boot, or with `gpupdate /target:computer /force`; GPP creates the task and it runs about 1 minute later. On the first run, the endpoint script also raises the CodeIntegrity log to `CILogSizeMB` (Event 1003).

| Step 5 check | Audit expectation |
|---|---|
| Computer in the target OU; `gpresult` applied GPOs | **Audit GPO only** |
| Scheduled task `WDAC-GPO-Deploy-Audit` | present, last result `0` |
| `state.json` / deploy log / events | `Deployed` or `NoChange` |
| CodeIntegrity log | at least `CILogSizeMB` at the last run (from `state.json`), else WARN |
| CiTool | GUID active at the **Audit package version**, authorized; `.cip` in `CiPolicies\Active` |
| Event 3099 | *"Refreshed and activated … <prefix>-Audit. id GPO-AUDIT-<version>. Status 0x0"* |
| `Win32_DeviceGuard` (`0` OFF · `1` AUDIT · `2` ENFORCING) | **V-243451 user `1 (AUDIT)`**, an open finding until Enforce. V-243450 kernel reads `1 (AUDIT)` or `2 (ENFORCING)`. |
| 3076 / 3077 since deployment | reported; 3076 in Audit points to `5_1` |
| FilePath rule folders of the published manifest, checked on the endpoint | admin-only; a missing or user-writable folder is a WARN, worded for option 18 (§3.2) |
| Option 18 on the endpoint | the active policy must match the published manifest (ON for new packages) |

After the table, step 5 prints the **STIG check** for each computer: **green** `2 (ENFORCING)` = compliant, **yellow** `1 (AUDIT)` = logs only, **red** `0 (OFF)` = App Control is not active. For the full STIG report of a PAW (findings, which policies produce each value, rule options, Windows built-in policies), run `.\7_DISA_STIG_CHECK.ps1` on it.

---

## 9. Step 5_1 — Screen the Audit Events

![What 5_1 does on the reference PAW: it reads the CodeIntegrity 3076 audit events and their 3089 signature records since the last boot, keeps only those of the published Audit package, de-conflicts them into one item per file with kernel and user scenarios apart and the deny rules of the base found first, builds allow rules from the file on disk or hash rules from the event, merges them into the Audit package's own policy with its options kept, proves the result, and reports RULES BUILT, CLEAN or GAPS](images/WDAC-GPO-Harvest.png)

<sub>Source: [`images/WDAC-GPO-Harvest.svg`](images/WDAC-GPO-Harvest.svg) · 1600 × 1487, generated from [`images/WDAC-GPO-Harvest.spec.json`](images/WDAC-GPO-Harvest.spec.json). The PNG is rendered from the SVG at 2x.</sub>

`5_1` replaces the Wizard's conversion of audit events into rules. Run it **on the reference PAW**, after the PAW runs the published Audit package, **after a reboot** (so drivers, services and startup items load under that Audit version) and **after every application has been used, started the way users start it**. Only files that ran get a rule, and a shortcut can start a different program: Firefox's Desktop icon, for example, is Mozilla's `desktop-launcher.exe`, which a `firefox.exe` rule doesn't cover. Start apps from the Desktop, the Start menu and the taskbar, as your users do.

```powershell
.\5_1_GPO_harvest_audit_events.ps1                                   # events since the last boot (default)
.\5_1_GPO_harvest_audit_events.ps1 -ReportOnly                       # show what it would do; write no policy
.\5_1_GPO_harvest_audit_events.ps1 -ExcludedAppPattern '(?i)(^|\\)wsl\.exe$'   # apps that must stay BLOCKED (here: WSL, denied by the kit)
.\5_1_GPO_harvest_audit_events.ps1 -Since AuditActivation            # since this Audit version was activated (Event 3099)
.\5_1_GPO_harvest_audit_events.ps1 -StartTime '2026-12-01 08:00'
```

### 9.1 What It Reads

- The **published Audit package** of the target OU's Audit GPO, its GUID and its PolicyID label `GPO-AUDIT-<version>`. **STOP** when none is published, when `PolicyGuid.txt` names another policy, or when this PAW does not run exactly that version (*"Its events would not be the package's"*).
- CodeIntegrity **3076** (audit block) and **3089** (signature) events from the window start, joined by Correlation ActivityID. Only the events of that GUID **and** label count; events of other policies are counted and ignored. AppLocker *MSI and Script* **8028 / 8039** events are reported, but no rules are built for them.
- The log is checked first: under `CILogSizeMB`, or an oldest record newer than the window start (*"wrapped"*), is a **WARN**. No reboot since the Audit version was activated is a **WARN** too.

### 9.2 How It De-Conflicts

| Rule | Why |
|---|---|
| **One item per file**, across all its events and hashes | The same file loads many times; it needs one decision |
| **Kernel (131) and user (12) scenarios kept apart** | A driver and a user-mode file need rules in different signing scenarios |
| **Deny rules of the base first**: file hash, file name + version range, file attributes of a denied signer, each only in the scenario that references it | An allow rule never beats a deny rule. A hit is reported as *Blocked by a deny rule* and **stays blocked** under Enforce. |
| **`-ExcludedAppPattern`** (path, original file name, product, publisher or process) | Applications that must stay blocked get no rule. An exclusion wins over a deny match, so a file the kit denies on purpose (`wsl.exe`: `ID_DENY_WSL`) no longer keeps the result at GAPS: exclude it and the screening can report CLEAN. |
| **Flags**: kernel · unsigned · user-writable · user profile · temp or download folder · wildcard · not on disk · changed since the event | Each is shown in the proposed list and the evidence, so you can judge before you answer Y |

### 9.3 How It Builds and Proves

1. The proposed rules are printed and written to `Harvest\<stamp>\harvest-evidence.md` and `.csv` (user names replaced with `%USERPROFILE%`). Then the **yellow Y/N prompt**.
2. **Files on disk:** the ConfigCI worker (`WDAC-Harvest-Worker.ps1`, in Windows PowerShell 5.1) builds rules at `-Level FilePublisher` with `-Fallback Hash` (the defaults) and merges them **into the published Audit package's own XML, base first**. It copies the files to a staging folder and scans them with **one** `Get-SystemDriver` call, because ConfigCI parses every catalog in `CatRoot` (about 30 s on a PAW) once per call: one call per file took about 40 minutes for 74 files, one scan takes about a minute. The rules are the same (they don't contain the path); the friendly names get the original paths back, and the copies are deleted.
3. **Files no longer on disk:** SHA1 and SHA256 Authenticode hash rules from the event, in the scenario it was audited in (Microsoft: the event log has enough information to allow such files by editing the policy XML).
4. The merged policy gets the base's **options, settings and HVCI value back exactly** (`Merge-CIPolicy` would union options), and every FriendlyName loses user names.
5. **Gate** before anything is written: identity, options = the base's, **every base rule kept** (compared by content, because `Merge-CIPolicy` renames IDs), every FileAttrib names a file, unique rule IDs, `cipolicy.xsd` schema, portability, and a compile test. Any FAIL stops with `C:\WDAC\Source` untouched.

### 9.4 Outcomes

| Result | Written | Next |
|---|---|---|
| **RULES BUILT** — files were left to allow | `C:\WDAC\Source\Base-Audit-Merged.xml` (the previous one is kept in `Harvest\<stamp>\backup\`) | `1 -Mode Audit`, `2 -Mode Audit`, `4 -Mode Audit` → reboot, use every app → `5_1` again |
| **CLEAN** — nothing left to allow | `C:\WDAC\Source\Base-Enforce.xml` = the screened Audit policy with Audit Mode OFF, checked to carry the same rules and options | `1 -Mode Enforce`, `2 -Mode Enforce`, `4`, `3 -Mode Enforce` |
| **GAPS** — `-ReportOnly`, or only files a deny rule blocks | no policy file | Review; exclude them, or change the base policy |

Every run writes `Harvest\<stamp>\harvest.json` (window, event counts, files per action, the policy files and their SHA-256). A finished run also writes `Harvest\latest.json`, which step 1 reads for *Audit before Enforce*; a `-ReportOnly` preview never does, and step 1 does not accept a preview as the screening. A stopped run keeps its record in its own folder only.

---

## 10. Enforce

```powershell
.\1_GPO_build_packages.ps1 -Mode Enforce        # 'Audit before Enforce' must be OK
.\2_GPO_create_gpos.ps1 -Mode Enforce
.\4_GPO_validate_gpos.ps1                       # both GPOs: same GUID, Audit < Enforce
.\3_GPO_set_mode.ps1 -Mode Enforce              # refuses an Enforce package that isn't above the published Audit
Start-Process wsl.exe                            # on a PAW: the known-block test (the kit denies WSL) - must fail
.\5_GPO_validate_endpoint.ps1 -ComputerName PAW01, PAW02 -BlockTestPattern 'wsl\.exe'
.\7_DISA_STIG_CHECK.ps1                         # on each PAW you prove: RESULT 2 / 2, both findings PASS
```

What happens on each endpoint at its next refresh: the Audit GPO no longer applies, so GPP **removes** `WDAC-GPO-Deploy-Audit`; the Enforce GPO creates `WDAC-GPO-Deploy-Enforce`, which replaces the Audit version with the higher Enforce version **in place, without a reboot**.

| Step 5 check | Enforce expectation |
|---|---|
| Applied GPOs | **Enforce GPO only** |
| CiTool | GUID active at the **Enforce package version**, authorized |
| `Win32_DeviceGuard` | **V-243450 kernel `2 (ENFORCING)` / V-243451 user `2 (ENFORCING)` — both PASS** |
| 3077 | Only the block-test app (expected with `-BlockTestPattern`). Anything else appears as *blocks to review*. |

**Then prove the block and the reboot:** launching the block-test app shows *"Your organization used App Control for Business to block this app"*; after a **reboot**, step 5 still passes, the deploy log shows the startup script (*"… is already active. run as NT AUTHORITY\SYSTEM from \\<domain>\SysVol\…"*) and the GroupPolicy/Operational log shows events **4018 / 5018**. Then run `.\7_DISA_STIG_CHECK.ps1` on that PAW and keep its output (in a transcript) as the STIG evidence: **`RESULT   2 / 2 = ENFORCING / ENFORCING   V-243450 PASS   V-243451 PASS`**, with the organization policy `<prefix>-Enforce` at the Enforce package version.

---

## 11. Ongoing Operations

### 11.1 Add or Change Applications

New applications are screened the same way, in Audit:

1. Demote the OU to Audit (§11.2), or — when only the reference PAW needs the new app first — keep the OU enforced and accept that the app is blocked there until the next Enforce package.
2. Install and use the new application on the reference PAW while it runs Audit, reboot, use it again, then `5_1`.
3. RULES BUILT → a new Audit round; CLEAN → `1 -Mode Enforce`, `2 -Mode Enforce`, `4`, `3 -Mode Enforce`.

Step 1 builds the next Audit round from `Base-Audit-Merged.xml` as long as a harvest record produced it, so earlier rounds' rules are kept; it warns if a published rule would be lost.

### 11.2 Demote Enforce → Audit

> [!CAUTION]
> Switching the link back to Audit **alone does nothing** on devices that already run the higher Enforce version, because the endpoint script never downgrades. `3_GPO_set_mode.ps1 -Mode Audit` warns about this.

Do it in **this order**. Switching first closes a race: if you publish while the Enforce link is still enabled, a device that refreshes in between could take a new, higher Enforce version and then ignore the new Audit one.

1. `.\3_GPO_set_mode.ps1 -Mode Audit`. Expect the warning. Devices stay enforced for now and log **2001** *"newer version active … not downgrading"*.
2. `.\1_GPO_build_packages.ps1 -Mode Audit`. The new version is above the published Enforce version.
3. `.\2_GPO_create_gpos.ps1 -Mode Audit`, then `.\4_GPO_validate_gpos.ps1`. Expect *Active mode: Audit* and a **WARN** that Enforce is not above Audit — expected until the next Enforce build.
4. Endpoints move to the new Audit version at their next refresh; `.\5_GPO_validate_endpoint.ps1` shows **UMCI = 1**.

To enforce again, screen (`5_1`) and build a new Enforce package (§10); it is above the new Audit version.

### 11.3 Add or Remove Devices

- **Add:** move the computer account into the target OU, then reboot or run `gpupdate /target:computer /force`. It gets whichever mode is enabled.
- **Remove from scope:** moving a computer out of the OU stops future updates, and GPP removes the task. **The policy stays on the device** until you remove it (§12).

### 11.4 Move an OU to Another Policy GUID

The endpoint script never removes a policy, so publishing a package with a **new** GUID into GPOs that carried an **old** one would leave devices running both base policies, which intersect. Step 2 therefore **stops** while either WDAC GPO carries another GUID, and step 0 FAILs its *Published … package* row. Move the OU in this order (each step asks Y/N):

1. `.\6_GPO_rollback.ps1 -Action DisableLinks` — the OU goes to mode *None*; devices keep the old policy for now.
2. `.\6_GPO_rollback.ps1 -Action RemovePolicy -ComputerName <every device in the OU>` — removes the old GUID (read from the GPO manifest) with CiTool, immediately.
3. `.\6_GPO_rollback.ps1 -Action RemoveGpos` — deletes the old pair.
4. Run the flow from §4 with the new kit: step 2 creates fresh GPOs.

If another GPO pair already carries the new GUID, point `AuditGpoName` / `EnforceGpoName` in `GPO-Settings.psd1` at that pair instead, and retire the old pair with the same three actions (run with the old pair's names). If that pair's packages were built by older scripts from another source (their `manifest.json` has no `PolicyXml`), `5_1` would merge into that old source: run the first screening with **`-BaseXml C:\WDAC\Source\Base-Audit.xml`** so the rules land in the kit, then publish the result as an Audit round and screen again before Enforce (§13.2 shows this run).

---

## 12. Rollback and Removal (Step 6)

```powershell
.\6_GPO_rollback.ps1 -Action DisableLinks                                  # OU -> mode None; devices KEEP their policy
.\6_GPO_rollback.ps1 -Action RemovePolicy -ComputerName PAW01, PAW02       # CiTool --remove-policy <GUID> (WinRM)
.\6_GPO_rollback.ps1 -Action RemoveGpos                                    # unlink + delete both GPOs
.\6_GPO_rollback.ps1 -Action DisableLinks -WhatIf                          # preview only, nothing changes
```

| Action | Effect | Guard |
|---|---|---|
| `DisableLinks` | No more deployments; the tasks are removed at the next refresh | Y/N confirmation |
| `RemovePolicy` | `CiTool --remove-policy`. **Takes effect immediately** (STIG `2 / 2` → `2 / 1` without a reboot). | **Refuses while any WDAC link is enabled**, because the GPO would redeploy it (`-Force` overrides for tests); then Y/N |
| `RemoveGpos` | Deletes both GPOs; devices keep their policy | Y/N confirmation |

> [!TIP]
> To relax the policy without removing it, publish a corrected package, or demote to Audit (§11.2). Both keep the devices managed.

---

## 13. Proving It

### 13.1 Tests (Change Nothing)

Both tests run elevated, in Windows PowerShell 5.1 or PowerShell 7, and write only under `%TEMP%`.

| Test | What it proves |
|---|---|
| [`tests/Test-WdacGpoPortability.ps1`](tests/Test-WdacGpoPortability.ps1) | The kit (hash, GUID, Audit Mode, portability, compiles, option 18 kept). The helpers (OU-in-domain, GPO names and paths, FilePath folder check and its option-18 wording, rule comparison). Then the **real steps** in two simulated domains with different names and OUs: `0`; `1`, `2`, `4 -Mode Audit` and `3 Audit`; a second Audit build that keeps every published rule; `5_1` **stopping** with nothing written on a device that doesn't run the simulated package; `1 -Mode Enforce` **refused** without a screening and built after a clean one with **options = kit minus Audit Mode**; `2`, `4`, `3 Enforce`, `4`; step 5's FilePath rows. In-memory stand-ins replace every AD and Group Policy command (the test refuses to start unless each resolves to its stand-in); each simulated SYSVOL is a folder behind `\\localhost\C$`; the real GPOs, links and active policies are compared before and after. |
| [`tests/Test-WdacHarvest.ps1`](tests/Test-WdacHarvest.ps1) | Path conversion and user-name removal. Recorded 3076 + 3089 events (same XML shape as the log) joined and parsed. De-conflict against the kit base: one item per file, deny rules by hash, by file name and by denied signer, each only in its own scenario, exclusions, missing files, flags. Hash rules from events in the right scenario, never twice, schema-valid. A **whole harvest** in a scratch folder with real files (rules from the 5.1 ConfigCI worker) and missing ones (hash rules): RULES BUILT, every base rule and option kept (**option 18 too**), no user name, record and evidence. A **CLEAN** screening that writes `Base-Enforce.xml` with the same rules and options minus Audit Mode. The gate failing on a lost option 18 and on an Enforce policy with an extra rule. Real 3076 events of this computer parsed read-only. |

```powershell
.\tests\Test-WdacGpoPortability.ps1   # results: %TEMP%\WDAC-GPO-Portability-<stamp>\Test-WdacGpoPortability.csv
.\tests\Test-WdacHarvest.ps1          # results: %TEMP%\WDAC-Harvest-Test-<stamp>\Test-WdacHarvest.csv
```

**Results (2026-12-02, kit `{352CC1A2-…}` v2026.11.22.1, on the lab reference PAW):**

| Test | Windows PowerShell 5.1 | PowerShell 7 |
|---|---|---|
| Portability | 139 checks: 124 OK, 15 INFO, **0 FAIL** | 139 checks: 124 OK, 15 INFO, **0 FAIL** |
| Harvest | 48 checks: 44 OK, 4 INFO, **0 FAIL** | 48 checks: 44 OK, 4 INFO, **0 FAIL** |

- Both simulated enclaves built Audit `2026.12.2.1` and Enforce `2026.12.2.3` from the kit, with **byte-identical** `.cip` files (Audit `03E1121E…`, Enforce `777C0402…`). The Audit package kept all 12 kit options and the Enforce package 11 (Audit Mode off); **option 18 stayed in both**.
- Refused with nothing changed: the other enclave's OU, a container, identical GPO names, a publish without confirmation, a user-profile rule, Enforce without `Base-Enforce.xml`, Enforce without a screening, `5_1` on a device that doesn't run the published package, and a publish into a GPO that carries another policy GUID (step 0 FAILs that row).
- The harvest built 16 rules for 8 files (3 from the file on disk, 3 from event hashes, 1 kept blocked by a deny rule, 1 excluded), kept every base rule and option, named no user, and the CLEAN screening produced `Base-Enforce.xml` with the same rules. The driver on disk (`null.sys`) got its rule in the **kernel** scenario. 200 real 3076 events of this PAW parsed.
- The real domain's GPOs, links and active policies were identical before and after.
- The INFO rows show what the checks report on this PAW: `C:\admin` is writable by *Authenticated Users* (with option 18 that rule **is** honored — fix it in the image, §3.2), and five FilePath rule folders don't exist on this PAW. (Its CodeIntegrity log is 500 MB since the GPO package raised it, so the earlier log-size INFO rows are gone.)

### 13.2 Proving Ground on One Device

Use this on the reference PAW before you trust the GPOs with more. It proves a **first-time deployment**, both delivery paths and a screening round.

| Step | Command | Expected |
|---|---|---|
| P0 | `0`; `1`, `2`, `4 -Mode Audit` (link disabled) | all PASSED; *Active mode: None* |
| P1 | `.\6_GPO_rollback.ps1 -Action RemovePolicy` on the device, if an earlier version of this GUID is active | `OperationResult 0`; the GUID is gone from CiTool |
| P2 | `.\3_GPO_set_mode.ps1 -Mode Audit -GpUpdate`, wait ~2 min, `.\5_GPO_validate_endpoint.ps1` | task deployed the Audit version; CodeIntegrity log raised (1003); **UMCI 1**; PASSED |
| P3 | Reboot; use every application; `.\5_1_GPO_harvest_audit_events.ps1 -ReportOnly`, then without `-ReportOnly` | the proposed list makes sense; RULES BUILT (repeat the Audit round) or CLEAN |
| P4 | `1`, `2 -Mode Enforce`, `4`, `3 -Mode Enforce -GpUpdate`, wait ~2 min, `5 -BlockTestPattern <regex>` | *Audit before Enforce* OK; Audit task removed; Audit → Enforce in place; **2 / 2**; PASSED |
| P5 | Run every approved app; launch the block-test app; reboot; step 5 again; `.\7_DISA_STIG_CHECK.ps1` | apps work; block-test app blocked (3077); GP events 4018/5018; STIG check **2 / 2**, both findings PASS |

**Proven on the lab reference PAW on 2026-12-02 with these scripts** (the OU's only computer; GPOs taken over from an earlier pair that already carried the kit's GUID, §11.4):

| Time | Step | Result |
|---|---|---|
| 08:20 | `5_1 -BaseXml C:\WDAC\Source\Base-Audit.xml` on the earlier Audit package's events | 259 × 3076 → 92 files: RULES BUILT for 90 (276 rules: 33 FilePublisher, 41 hash from the file, 16 hash from the event); `wsl.exe` stays blocked by the kit's deny rule; every gate OK |
| 09:02 | `1`, `2`, `4 -Mode Audit`; `gpupdate /force` | Audit v2 `2026.12.2.1` active at 09:04 through the task; CodeIntegrity log raised to 500 MB; step 5 PASSED, **0 new 3076** |
| 09:35 | Reboot; use the applications | 3 × 3076 since boot, all `wsl.exe` |
| 09:40 | `5_1 -ExcludedAppPattern '(?i)(^\|\\)wsl\.exe$'` | **CLEAN in 24 s**; `Base-Enforce.xml` = the Audit v2 rules, Audit Mode off |
| 09:41 | `1`, `2 -Mode Enforce`; `4`; `3 -Mode Enforce -GpUpdate` | *Audit before Enforce* OK; Enforce `2026.12.2.2` active at 09:42:55, **in place, no reboot** |
| 09:43 | `wsl.exe`; `5 -BlockTestPattern 'wsl\.exe'`; `7_DISA_STIG_CHECK.ps1` | `wsl.exe` blocked (3077); step 5 PASSED; **RESULT 2 / 2, V-243450 and V-243451 PASS** |

The first harvest took 41 minutes, because the rule worker then made one ConfigCI call per file (§9.3); with one catalog scan for all files it takes about a minute.

The earlier two-package flow was proven this way in the lab in October 2026: a first-time deployment from no policy to Audit (STIG `2/1`) and then Enforce in place (STIG `2/2`), surviving a cold boot through both the startup script and the task, and a demotion from Enforce to Audit in place without a reboot (record: `C:\WDAC\GPO\Logs\GPO-Walkthrough-Log.md`).

---

## 14. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Step 1 Enforce: **STOP** *"…\Base-Enforce.xml not found"* | No CLEAN screening yet | Screen with `5_1` until it reports CLEAN |
| Step 1 Enforce: **WARN** *Audit before Enforce* + Y/N | No harvest record, a harvest of another Audit version, not CLEAN, or rules that differ from the published Audit | Answer **N**; publish and screen the current Audit version (§9). `-NoConfirm` builds anyway and records it. |
| Step 1: **WARN** *Base-Audit-Merged.xml exists but no harvest record … produced it* | The file was copied or edited by hand | Use it deliberately with `-AuditXml`, or run `5_1` again |
| Step 1 Audit: **WARN** *rule(s) of the published Audit … are not in this source* | The source lost rules (e.g. the kit base after harvest rounds) | Build from `Base-Audit-Merged.xml` or `-AuditXml` with the full rule set |
| Step 1 / 2 / 3: **STOP** *Enforce v… is not above the published Audit v…* | A new Audit round was published after the Enforce package | Screen it (`5_1`) and build a new Enforce package |
| Step 2: **STOP** *"'…' publishes policy {old} … two base policies intersect"* / step 0: **FAIL** *Published … package … not PolicyGuid.txt* | The WDAC GPOs carry another policy GUID than the kit | Move the OU off the old policy, or point the settings at the GPOs that carry the kit's GUID (§11.4) |
| Step 4: **WARN** *Version order* | Between rounds the Audit package is newer than the last Enforce package | Expected while the OU is in Audit. A **FAIL** means the Enforce link is enabled: rebuild Enforce first. |
| `5_1`: **STOP** *this device does not run the published Audit package* | The PAW hasn't applied the published version yet, or isn't in the OU | `gpupdate /target:computer /force`, wait ~2 min, check step 5, then reboot and run `5_1` |
| `5_1`: **STOP** *… PolicyGuid.txt says …* | `C:\WDAC\Source` holds another policy's kit | Copy the right kit (§3.2) |
| `5_1`: **WARN** *Log covers the window* / *CodeIntegrity log size* | The log wrapped or is below `CILogSizeMB` | Let the endpoint script raise it (Event 1003), reboot, use the apps, run `5_1` again |
| `5_1`: **WARN** *Blocked by a deny rule* | A deny rule of the base matches the file (a Microsoft block rule or a denied signer) | It stays blocked under Enforce. Keep it blocked (`-ExcludedAppPattern`), or change the base policy deliberately. |
| `5_1`: **WARN** *MSI, script and packaged-app events* | 8028 / 8039 events of this policy | `5_1` builds no rules for them; review the files listed |
| Steps 0 / 5: **WARN** *FilePath folder … writable by …* | A FilePath rule folder is user-writable; with option 18 the rule is honored there | Remove the write access in the image (§3.2), or allow those files by publisher or hash |
| Steps 0 / 1 / 5_1: **FAIL** *user-profile rules* | A FilePath rule names `C:\Users\<name>` | Run the `Remove-CIPolicyRule` command the row prints, then the step again |
| Step 5: **WARN** *state.json has no CILog record* | The endpoint ran a `Deploy-WDACPolicy.ps1` from before the log-size step | Publish a new package (1 and 2) |
| Deploy log **2006** *CodeIntegrity … log NOT raised* | `wevtutil` failed, or a manual run without `-NoConfirm` | Check the log text; the policy itself was still deployed |
| Step 5: *"WDAC-GPO-Deploy-<Mode> not present"* | The endpoint hasn't refreshed Group Policy yet | `gpupdate /target:computer /force` on it, wait ~1–2 min |
| Step 5: *applied GPOs* missing the WDAC GPO | Computer not in the OU, link disabled, or security filtering | Check the computer DN; `4_GPO_validate_gpos.ps1`; `gpresult /scope computer /r` |
| Under Enforce, an app is blocked (3077) from one shortcut but starts from another | The shortcut starts a launcher with another original file name that never ran during the screening, e.g. Firefox's Desktop `Firefox.exe` = Mozilla's `desktop-launcher.exe` | Start the app the way it was screened, or screen the launcher in Audit (§11.1) |
| Deploy log **2001** *"newer version active … not downgrading"* | You switched Enforce → Audit, or published an older package | Build a new, higher Audit package (§11.2) |
| Deploy log **2002** *another custom base policy* | A different base policy is active (intersection) | Remove that policy, or keep that device out of the OU |
| Deploy log **3004** *hash mismatch* | Payload in SYSVOL altered, or SYSVOL replication incomplete | `4_GPO_validate_gpos.ps1` (checks every DC); re-run step 2 |
| Deploy log **3001** / **2003** | No `CiTool.exe` (before 22H2) / a server or DC in the OU | Upgrade the endpoint / move it out of the OU |
| Deploy log **3006** *NOT deployed - cannot answer the Y/N confirmation* | `Deploy-WDACPolicy.ps1` started without `-NoConfirm` by something other than the GPO | Pass `-NoConfirm`, or let the GPO run it |
| Steps 1, 2, 3, 5_1, 6: **FAIL** *"needs a Y/N confirmation, but the session is non-interactive"* | Run from automation, a remote session or a redirected console | Run interactively, or add `-NoConfirm` |
| Step 4 **FAIL** *BOTH links are enabled* | Links edited by hand in GPMC | `3_GPO_set_mode.ps1 -Mode Audit\|Enforce` |
| Step 4 **FAIL** *version AD/SYSVOL* differ | Replication in progress, or a manual SYSVOL edit | Wait for replication; re-run step 2 |
| Any step: **STOP** *"target OU … is not in domain …"* / *"… is not an organizational unit"* | `TargetOU` of another domain, or a container | Set `TargetOU` to an OU of this domain, or leave it empty on a PAW in the target OU |
| Any step: **STOP** *"AuditGpoName and EnforceGpoName are both '…'"* | Both names are the same | Give the two GPOs different names, or leave both empty |
| Step 3: **STOP** *"GPO '…' … does not exist or publishes no package"* | That mode was never published, or this run's OU differs from step 2's | Run steps 1 and 2 for that mode with the same target OU |
| Step 5: **FAIL** *`<name>` not checked* (e.g. *WinRM cannot process the request …*) | The name isn't reachable over WinRM, or it is this computer under a name the script doesn't recognise. The other computers in `-ComputerName` are still checked. | `Test-WSMan <name>`; or, on the endpoint itself, run step 5 **without** `-ComputerName` |
| Step 5: **WARN** *event source WDAC-GPO is not registered* | The endpoint script hasn't run on that computer yet | `gpupdate /target:computer /force`, wait ~2 min, run step 5 again |

---

## Appendix A — Script Parameters

| Script | Parameters (default) |
|---|---|
| `0_GPO_pre-flight.ps1` | `-TargetOU` |
| `1_GPO_build_packages.ps1` | **`-Mode Audit\|Enforce`** (required) · `-AuditXml` (§6.1) · `-EnforceXml` (`<WdacRoot>\Source\Base-Enforce.xml`) · `-Version` (auto: today's `YYYY.MM.DD.N` above every known version; a lower explicit value is refused) · `-SupplementalXml` (`@()`) · `-NoConfirm` (Enforce without a screened Audit) |
| `2_GPO_create_gpos.ps1` | **`-Mode Audit\|Enforce`** (required) · `-PackagePath` (`Packages\latest-<Mode>.txt`) · `-TargetOU` · `-AuditGpoName` · `-EnforceGpoName` · `-TaskIntervalHours` · `-NoConfirm` |
| `3_GPO_set_mode.ps1` | **`-Mode Audit\|Enforce\|None`** · `-GpUpdate` (this computer) · `-TargetOU` · GPO names · `-NoConfirm` |
| `4_GPO_validate_gpos.ps1` | `-Mode Audit\|Enforce\|Both` (none = both, a GPO not published yet is OK) · `-TargetOU` · GPO names |
| `5_GPO_validate_endpoint.ps1` | `-ComputerName` (this computer, checked locally without WinRM; other names use WinRM) · `-ExpectedMode` (from the enabled link) · `-BlockTestPattern` (`''`) · `-TargetOU` · GPO names |
| `5_1_GPO_harvest_audit_events.ps1` | `-Since LastBoot\|AuditActivation` (`LastBoot`) · `-StartTime` · `-Level FilePublisher\|SignedVersion\|Publisher\|Hash` (`FilePublisher`) · `-Fallback` (`Hash`) · `-ExcludedAppPattern` (`''`) · `-BaseXml` (the published Audit package's XML) · `-ReportOnly` · `-NoConfirm` · `-TargetOU` · GPO names |
| `6_GPO_rollback.ps1` | **`-Action DisableLinks\|RemovePolicy\|RemoveGpos`** · `-ComputerName` (this computer) · `-TargetOU` · `-AuditGpoName` · `-EnforceGpoName` · `-Force` · `-NoConfirm` · `-WhatIf` |
| `7_DISA_STIG_CHECK.ps1` | — (none). Run it **on** the PAW, elevated; it reads that device only and writes no file. |
| `Deploy-WDACPolicy.ps1` *(endpoint, run by the GPO)* | `-Mode Audit\|Enforce` · `-PayloadPath` (its own folder) · `-NoConfirm` (always passed by the GPO) |
| `WDAC-GPO-Common.ps1`, `WDAC-Harvest.ps1`, `WDAC-Harvest-Worker.ps1`, `WDAC-Version.ps1`, `WDAC-Confirm.ps1` *(helpers)* | Dot-sourced or started by the steps. `WDAC-Version.ps1`, `WDAC-Confirm.ps1` and `7_DISA_STIG_CHECK.ps1` are byte-identical to the copies in `standalone/scripts/`; keep both in step (the portability test checks it). |
| `tests\Test-WdacGpoPortability.ps1`, `tests\Test-WdacHarvest.ps1` *(change nothing)* | `-KitPath` (`..\..\policy`, the repo's kit) · `-ScriptsPath` (`..\scripts`) · `-WorkRoot` (`%TEMP%\…-<stamp>`). Keep `-WorkRoot` short: Windows PowerShell 5.1 can't write the simulated SYSVOL paths past 260 characters. |

## Appendix B — What the GPOs Contain

```text
\\<domain>\SYSVOL\<domain>\Policies\{GPO-GUID}\
  GPT.INI                                        computer version (kept equal to AD versionNumber)
  Machine\Registry.pol                           HKLM\Software\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon\SyncForegroundPolicy = 1
  Machine\Scripts\scripts.ini                    [Startup] 0CmdLine=powershell.exe / 0Parameters=... -Mode <Mode> -NoConfirm   (UTF-16 LE)
  Machine\Scripts\Startup\WDAC\
      {POLICY-GUID}.cip                          compiled policy of that mode
      manifest.json                              Mode, Policies[] {Type, PolicyGuid, Version, Name, File, Sha256}, SourceXml(+Sha256),
                                                 PolicyXml(+Sha256), PolicyIdLabel, CILogSizeMB, FilePathRules[], Options[], AuditCheck (Enforce)
      Deploy-WDACPolicy.ps1                      endpoint script
  Machine\Preferences\ScheduledTasks\ScheduledTasks.xml   TaskV2 WDAC-GPO-Deploy-<Mode> (Replace, removePolicy=1, SYSTEM)
AD: CN={GPO-GUID},CN=Policies,CN=System,<domain DN>
  gPCMachineExtensionNames = [{00000000-…}{CAB54552-…}][{35378EAC-…}{D02B1F72-…}][{42B5FAAE-…}{40B6664F-…}][{AADCED64-…}{CAB54552-…}]
                              GPP core           Registry            Scripts            GPP Scheduled Tasks
```

## Appendix C — Endpoint Artifacts and Event IDs

| Artifact | Path |
|---|---|
| Deploy log | `C:\Windows\Logs\WDAC-GPO\Deploy-WDACPolicy.log` (rotates at 2 MB) |
| State | `C:\ProgramData\WDAC-GPO\state.json` (last run, result, before/after versions, KMCI/UMCI, last change, `CILog` {WantMB, BeforeMB, AfterMB, Action}) |
| Local copy of the deployed `.cip` | `C:\ProgramData\WDAC-GPO\{POLICY-GUID}.cip` |
| Scheduled task | `\WDAC-GPO-Deploy-Audit` or `\WDAC-GPO-Deploy-Enforce` |
| Event log | **Application**, source **WDAC-GPO** |

| Event ID | Level | Meaning |
|:---:|---|---|
| 1000 | Information | Package version already active (no change) |
| 1001 | Information | Policy deployed (old → new version) |
| 1002 | Information | `Win32_DeviceGuard` UMCI matches the mode |
| 1003 | Information | `Microsoft-Windows-CodeIntegrity/Operational` raised to `CILogSizeMB` |
| 2001 | Warning | A newer version is active; not downgrading |
| 2002 | Warning | Another custom base policy is active (intersection) |
| 2003 | Warning | Skipped: not a Windows client edition |
| 2004 | Warning | UMCI doesn't match the mode |
| 2005 | Warning | Manual run: the new version was **not confirmed** at the Y/N prompt, so nothing was deployed |
| 2006 | Warning | The CodeIntegrity log was **not** raised (wevtutil failed, not confirmed, or an invalid `CILogSizeMB`); the policy step still ran |
| 2010 | Warning | Another run is in progress |
| 3000–3005 | Error | Unexpected error / no CiTool / mode mismatch / file missing / hash mismatch / CiTool failed |
| 3006 | Error | Not deployed: the session can't answer the Y/N prompt and `-NoConfirm` was not passed |

## Appendix D — Files on the Reference PAW

| Path | Written by | Content |
|---|---|---|
| `C:\WDAC\Source\Base-Audit.xml`, `PolicyGuid.txt`, `SHA256SUMS.txt` | you (the kit) | the common base, its GUID and hashes |
| `C:\WDAC\Source\Base-Audit-Merged.xml` | `5_1` (RULES BUILT) | the published Audit policy + the new rules |
| `C:\WDAC\Source\Base-Enforce.xml` | `5_1` (CLEAN) | the screened Audit policy, Audit Mode OFF |
| `C:\WDAC\GPO\Packages\<stamp>\<Mode>\` | step 1 | `{GUID}.cip`, `manifest.json`, `Deploy-WDACPolicy.ps1` |
| `C:\WDAC\GPO\Packages\<stamp>\xml\` | step 1 | the exact XML behind the `.cip`, and its source |
| `C:\WDAC\GPO\Packages\latest-Audit.txt`, `latest-Enforce.txt` | step 1 | the newest package of each mode (step 2's default) |
| `C:\WDAC\GPO\Harvest\<stamp>\` | `5_1` | `harvest.json`, `harvest-evidence.csv` / `.md`, `work\` (worker request/result, merged XML, compile test), `backup\` |
| `C:\WDAC\GPO\Harvest\latest.json` | `5_1` (finished run, not `-ReportOnly`) | the last harvest record, read by step 1 |
| `C:\WDAC\GPO\Logs\` | every step | transcripts and PASS / WARN / FAIL CSVs |
