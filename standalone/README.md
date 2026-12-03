# App Control for Business (WDAC) — Standalone Deployment: One PAW, No GPO

> [!TIP]
> **One of two deployment paths in this repo.** This guide configures **one device** directly with PowerShell. To roll the policy out to an OU of PAWs with Group Policy, use the **[GPO deployment](../gpo/README.md)** instead. Not sure which? See the [repo README](../README.md#choose-your-deployment).

> [!NOTE]
> This guide takes a Windows 11 Privileged Access Workstation (PAW) from no custom App Control policy to an enforced, multiple-policy-format base policy. It closes DISA PAW STIG **V-243450** and **V-243451** (`Win32_DeviceGuard` = **`2 / 2`**). Use the shared policy kit and [Wizard-free run](#wizard-free-standalone-run) in PowerShell 7 or Windows PowerShell 5.1. No agent, Wizard, GPO, or code-signing PKI is required.

> [!IMPORTANT]
> **Managed Installer (Option 13) is ON in this guide.** Software deployed by **MECM** (Microsoft Configuration Manager) or **Intune** is trusted automatically once that tool is set up as a *managed installer*. The option has **no effect until the managed installer is configured** on the device. See **[2. Managed Installer (MECM / Intune)](#2-managed-installer-mecm--intune)**.

## Wizard-free standalone run

Use an elevated console on the PAW. Keep `C:\WDAC` and the scripts writable only by trusted administrators. Run the scripts from a full checkout, or copy `standalone\scripts` and put these three shared files from `gpo\scripts` next to them: [`WDAC-Policy.ps1`](../gpo/scripts/WDAC-Policy.ps1), [`WDAC-Harvest.ps1`](../gpo/scripts/WDAC-Harvest.ps1), and [`WDAC-Harvest-Worker.ps1`](../gpo/scripts/WDAC-Harvest-Worker.ps1). No OU, RSAT, AD, or SYSVOL is needed. The worker uses Windows PowerShell 5.1 and ConfigCI even when you start the harvester from PowerShell 7.

> [!WARNING]
> **Option 18 is on by default in Audit and Enforce.** Its name is `Disabled:Runtime FilePath Rule Protection`: enabling it turns **off** the runtime ACL check for FilePath rules. Before deploying, verify that allowed files and folders (including subfolders covered by wildcards) cannot be modified by standard users. If a location must stay user-writable, replace the path allow rule with a suitable publisher or hash rule.

1. Run `.\0_pre-flight.ps1`, then [verify and copy the policy kit](../policy/README.md) to `C:\WDAC\Source`. Run `.\0_1_validate_base_policy.ps1` and `.\1_compile_and_deploy.ps1`. If an Audit baseline or merged standalone version with option 18 is already active and its exact `.xml`/`.cip` archive pair is present in `C:\WDAC\Compiled`, use that version instead.
2. **Reboot**, then exercise the required applications as users actually launch them. Include startup components, services, updaters and drivers. Audit events tell you what ran, **not** what to trust.
3. Preview, then review and stage:

   ```powershell
   $Block = '(?i)(^|\\)wsl\.exe$' # example; set for software you intend to keep blocked
   .\3_2_harvest_audit_policy.ps1 -ExcludedAppPattern $Block -ReportOnly
   .\3_2_harvest_audit_policy.ps1 -ExcludedAppPattern $Block
   ```

4. On **RULES BUILT**, run `.\3_2_harvest_audit_policy.ps1 -Mode DeployAudit` to apply the reviewed `Base-Audit-Merged.xml` as the next Audit version. Reboot, test, then harvest again. On **GAPS**, review the evidence and resolve the remaining events before enforcing. Never approve a rule for a file you cannot identify.
5. On **CLEAN**, the harvester stages `Base-Enforce.xml` from the exact screened Audit policy, changing only Audit Mode among the options. Run `.\3_2_harvest_audit_policy.ps1 -Mode Enforce` when ready to deploy. It verifies the recorded candidate hash and screens the current Audit window again. Both deployment modes require a harvest from the current boot; if you rebooted since harvesting, repeat the application tests and harvest again before deploying. Then run [the STIG and layout checks](#10-phase-6--verify-step-8).

**Rule selection:** the worker tries **FilePublisher** first for an unchanged signed binary with usable file/version metadata. This is publisher-based but narrower than trusting everything the publisher signs. It falls back to **Hash**. For a changed or missing file it uses valid **Authenticode hashes from the event**, not the replacement on disk. Use `-AllowPublisherFallback` only if you intend to consider broader **Publisher** trust; review the actual generated rules and signers before approving. This switch cannot be combined with `-NoConfirm`. No unsigned filename-only or automatic folder-wide rules are generated. Kernel and user scenarios, existing deny rules, settings, and options (including option 18) stay intact.

**What qualifies as CLEAN:** the active policy must match its archived XML and binary. The harvester matches 3076 events to the policy GUID, label, and binary hash, and joins 3089 signature details by Activity ID. Missing activation, an unreadable or truncated CodeIntegrity log, an unresolved event, or a stale boot/version prevents enforcement. AppLocker 8028/8039 events for the policy are reported as gaps, not converted to PE rules. Use `-ExcludedAppPattern` only for intentional blocks. `-ReportOnly` never stages candidate XML or updates the deployment record.

Review the CSV, Markdown, and `harvest.json` under `C:\WDAC\Harvest\<run>\`. `latest.json` identifies the latest non-preview result and hashes; deploy only with `3_2_harvest_audit_policy.ps1` so the gates are applied. The legacy Wizard conversion, merge, screening and enforce steps below are **not required** for this path.

**Upgrading an old standalone Audit policy:** If the active revision lacks option 18, back up `C:\WDAC\Source\Base-Audit.xml` and replace that working file with a copy of the exact archived XML for the active revision. This keeps the current rules. Verify the FilePath rule folders are admin-only, then run `1_compile_and_deploy.ps1` to enable option 18 in the next Audit revision. Reboot and screen again before enforcing.

To exercise the harvester in scratch folders with native ConfigCI and simulated activation/events, run [`.\tests\Test-WdacStandaloneHarvest.ps1`](tests/Test-WdacStandaloneHarvest.ps1) from `standalone\` in Windows PowerShell 5.1 or PowerShell 7. It needs Git for a signed test executable and deploys nothing.

---

## Contents

1. [Overview](#1-overview)
2. [Managed Installer (MECM / Intune)](#2-managed-installer-mecm--intune)
3. [Plan Your Run](#3-plan-your-run)
4. [Scripts at a Glance — Run Order](#4-scripts-at-a-glance--run-order)
5. [Phase 1 — Prepare (Step 0)](#5-phase-1--prepare-step-0)
6. [Phase 2 — Baseline Audit Policy (Steps 1 – 2)](#6-phase-2--baseline-audit-policy-steps-1--2)
7. [Phase 3 — Capture What Your Apps Need (Steps 3 – 4)](#7-phase-3--capture-what-your-apps-need-steps-3--4)
8. [Phase 4 — Merge and Screen (Step 5)](#8-phase-4--merge-and-screen-step-5)
9. [Phase 5 — Enforce (Steps 6 – 7)](#9-phase-5--enforce-steps-6--7)
10. [Phase 6 — Verify (Step 8)](#10-phase-6--verify-step-8)
11. [Rollback and Fix-Forward](#11-rollback-and-fix-forward)
12. [Troubleshooting and Lessons Learned](#12-troubleshooting-and-lessons-learned)
- [Appendix A — Script Parameter Reference](#appendix-a--script-parameter-reference)
- [Appendix B — PowerShell 7 and Windows PowerShell 5.1](#appendix-b--powershell-7-and-windows-powershell-51)
- [Appendix C — Agent Handover and Audit Log Protocol](#appendix-c--agent-handover-and-audit-log-protocol)

---

## 1. Overview

### 1.1 The Two STIG Findings This Guide Closes

Both findings come from the **Microsoft Windows PAW STIG**. Each requires a Device Guard (App Control) code integrity policy that restricts which applications can run on the PAW.

| Vulnerability ID | STIG ID | Severity | What it checks (`Win32_DeviceGuard`) | Passing value |
|---|---|:---:|---|:---:|
| **V-243450** | `WPAW-00-001050` | CAT II | `CodeIntegrityPolicyEnforcementStatus` — kernel-mode code integrity | **`2`** |
| **V-243451** | `WPAW-00-001060` | CAT II | `UsermodeCodeIntegrityPolicyEnforcementStatus` — user-mode code integrity (UMCI) | **`2`** |

The Vulnerability ID and STIG ID stay the same across STIG releases; the Rule ID (`SV-243450r…_rule`) changes with each release.

`0` = **OFF** · `1` = **AUDIT** · `2` = **ENFORCING** (DISA's check text: *Not Configured · Audit · Enforced*). Only `2` passes. Every script prints the number with its meaning, e.g. `2 (ENFORCING)`. The values are recorded at every stage, so you can prove that **your** policy is what moves the PAW to `2 / 2`. `7_DISA_STIG_CHECK.ps1` also names the policy, version and GUID that produce each value (§10, Step 8.1).

> [!NOTE]
> **The starting values are not always `0 / 0`.** Newer Windows 11 builds load Microsoft platform policies out of the box. Smart App Control in *Evaluation* runs audit-mode UMCI, and the vulnerable-driver blocklist enforces kernel mode, so the PAW can start at **`2 / 1`**. That is fine: record what you see in Step 0 and finish at `2 / 2`.

### 1.2 Environment and Scope

| Item | Value (lab example — substitute your own) |
|---|---|
| Target | `PAW01` — Windows 11 Enterprise (Hyper-V VM); host `HV-HOST01` |
| Account | `admin@example.local` (or local admin `.\admin` before domain join) |
| Tools | PowerShell 7 (`pwsh`) or Windows PowerShell 5.1, ConfigCI and `CiTool.exe`. The Wizard is only for the legacy walkthrough. Supported: Windows 11 Enterprise **24H2 or later** (tested on 25H2); `CiTool.exe` exists since 22H2, but 22H2 / 23H2 are untested. |
| Policy architecture | **Multiple Policy Format** (`{PolicyID}.cip` in `C:\Windows\System32\CodeIntegrity\CiPolicies\Active\`), **Allow Supplemental Policies** on |
| Deployment | Unsigned policy, live updates with `CiTool.exe --update-policy` (no reboot needed to apply) |
| Software distribution | **MECM** and/or **Intune** as managed installer (Option 13) |
| Approved apps | Everything the PAW needs. Review the harvester's audit evidence against your approved software. |
| Block-test app *(optional)* | One installed app you deliberately leave out and never launch during the audit (the lab used Firefox). It must be blocked once enforced. |
| Working folders | `C:\WDAC\{Source,Compiled,Events,Logs,Harvest}` on the PAW; scripts in the checkout or `C:\WDAC-Scripts\` |
| Reference repo | [dcodev1702/WDAC-Win11-PAW-STIG](https://github.com/dcodev1702/WDAC-Win11-PAW-STIG/blob/main/README.md) |

### 1.3 How the Workflow Fits Together

In the [Wizard-free flow](#wizard-free-standalone-run), deploy the Audit baseline, reboot and test, then harvest. Deploy the next Audit revision if needed and repeat. When screening is CLEAN, stage and deploy Enforce, then verify the active policy.

The diagram below illustrates the **legacy manual workflow** documented in sections 4–9.

![WDAC reference policy workflow on one PAW: phases 1 and 2 prepare the device and deploy an audit-mode baseline (v1); phases 3 and 4 run every needed app, turn the 3076 events into sanitized allow rules, merge them (v2) and screen until no new events appear; phases 5 and 6 turn Audit Mode off, deploy the enforced policy (v3, or prepare it only for the GPO guide) and verify V-243450 and V-243451; all stages share one policy GUID with a rising date-based version applied live by CiTool, and later application rounds merge into Base-Enforce.xml](images/WDAC-Config-Workflow.png)

<sub>Source: [`images/WDAC-Config-Workflow.svg`](images/WDAC-Config-Workflow.svg) · 1600 × 1778. The PNG is rendered from the SVG at 2x: edit the SVG, then re-render the PNG, and keep both.</sub>

### 1.4 The Golden Rules

1. **Deploy the baseline Audit policy before capturing events.** Saving the XML alone does not activate the policy or produce Event 3076 for it.
2. **One `PolicyID` GUID for every revision.** Never use `-ResetPolicyID`. Each stage keeps the GUID and raises `VersionEx`, so Windows replaces the policy in place instead of stacking a second one.
3. **Keep the rules already in use.** The harvester merges into the exact active Audit XML. In the legacy workflow, merge the approved event rules into the appropriate base and never deploy `Events-Allow.xml` on its own.
4. **Preserve policy options across screening.** `Merge-CIPolicy` can union options; the harvester restores the base options and retains option 18. Verify FilePath allow-rule ACLs before deploying.
5. **Time-box the events.** The harvester reads `3076` (would block) and correlated `3089` (signature details) from the current boot window. It refuses to certify a window that the CodeIntegrity log no longer covers.
6. **Reboot after deploying each Audit revision.** Policies apply live, but some startup services, drivers, and updaters need a reboot to run under the new revision. Then exercise the required applications.
7. **Review rules before approving them.** Audited execution does not authorize an app. If you use the legacy Wizard flow, run Step 4.3 to sanitize its event-derived rules before merging.

### 1.5 Version and ID Progression

| Stage | XML file | Friendly name | Policy ID label | `VersionEx` (example: all stages on 2026-10-23) | Mode | Expected STIG (KMCI / UMCI) |
|---|---|---|---|---|---|:---:|
| Pre-flight | — | *(Microsoft platform policies only)* | — | — | — | `0 / 0` *or* `2 / 1` |
| Baseline audit | `Base-Audit.xml` | `PAW-WDAC-Audit-Baseline` | `PAW-AUDIT-BASE-v1` | `2026.10.23.1` | Audit | `1 / 1` *or* `2 / 1` |
| Merged audit | `Base-Audit-Merged.xml` | `PAW-WDAC-Audit-Merged` | `PAW-AUDIT-MERGED-<version>` (`PAW-AUDIT-MERGED-v2` in the legacy flow) | `2026.10.23.2` | Audit | `1 / 1` *or* `2 / 1` |
| **Enforced** | `Base-Enforce.xml` | `PAW-WDAC-Enforced` | `PAW-ENFORCED-<version>` (`PAW-ENFORCED-v3` in the legacy flow) | `2026.10.23.3` | **Enforce** | **`2 / 2`** |
| *Fix-forward (optional)* | `Base-Audit-Merged.xml` | `PAW-WDAC-Audit-Merged` | `PAW-AUDIT-MERGED-v2` | next version (§11 Option A) | Audit | `1 / 1` *or* `2 / 1` |
| *Later round (optional)* | `Base-Audit-Merged.xml` (merged into `Base-Enforce.xml`) | `PAW-WDAC-Audit-Merged` | `PAW-AUDIT-MERGED-v2` | next version (§11 Option D) | Audit | `1 / 1` *or* `2 / 1` |
| *Prepared for GPO (optional)* | `Base-Enforce.xml` (`6_enforce_policy.ps1 -PrepareOnly`) | `PAW-WDAC-Enforced` | `PAW-ENFORCED-v3` | next version | **not deployed**; the GPO guide can build an Enforce package from it (`1_GPO_build_packages.ps1 -Mode Enforce -EnforceXml`), but its own flow screens with `5_1` instead (GPO README §9) | unchanged |

**Every stage keeps its exact XML next to its binary**, under the same versioned name: `C:\WDAC\Compiled\PAW-WDAC-<Stage>_v<version>.xml` + `.cip` (e.g. `PAW-WDAC-Enforced_v2026.10.24.6.xml`). The working files in `C:\WDAC\Source` keep their fixed names because the scripts and the Wizard steps use them. The versioned copies are the history: you can always see which XML produced a binary, and rebuild it.

**Versions are date-based: `YYYY.MM.DD.N`.** The date is the local date the script runs, and the counter **N** restarts at **1** each day. Administrators can read from the version when a policy was built. Scripts 1, 4 and 6 choose the version with `scripts\WDAC-Version.ps1`. A stage run on a later day gets that day's date: a baseline on 10-23 and an enforce on 10-24 give `2026.10.23.1` → `2026.10.24.1`.

> [!IMPORTANT]
> Windows replaces the active policy only when the new `VersionEx` is **higher** than the one loaded. It compares the four parts in order, so the date outranks the counter. A new version is **never lower than the highest version already known** for the policy: the active one in CiTool, the previous stage's XML, the archived `PAW-WDAC-*_v<version>.cip` files, and the **GPO packages built on this device** (`C:\WDAC\GPO\Packages\*\*\manifest.json`, if you use the GPO guide). A version a published Audit or Enforce package already uses is never reused. If a clock is wrong or a later-dated version already exists, the scripts continue after that version instead of going backwards. Each part is a number, so 9 October shows as `2026.10.9.1` (no leading zeros).

### 1.6 Policy Rule Options — What Changes Between Audit and Enforce

The harvester carries the screened rules and options into Enforce, removing only **`Enabled:Audit Mode`**. The deployed revision also gets a new version, name and label; its policy GUID does not change.

**Options that stay ENABLED (audit → enforced)**

| Option | Rule # | Wizard toggle | Why |
|---|:---:|---|---|
| `Enabled:UMCI` | 0 | User Mode Code Integrity | Makes **V-243451** report `2` |
| `Required:WHQL` | 2 | Require WHQL | Kernel drivers must be WHQL-signed |
| `Enabled:Unsigned System Integrity Policy` | 6 | Unsigned System Integrity Policy | `.cip` is unsigned — no PKI needed |
| `Enabled:Advanced Boot Options Menu` | 9 | Advanced Boot Options Menu | F8 recovery menu stays available |
| `Enabled:Boot Audit On Failure` | 10 | Boot Audit on Failure | A failing boot-critical driver is audited instead of blocking boot |
| `Disabled:Script Enforcement` | 11 | Disable Script Enforcement | PowerShell stays in `FullLanguage` (the option is *present*; "Disabled" is part of its name) |
| **`Enabled:Managed Installer`** | **13** | **Managed Installer** | **Trusts files installed by MECM / Intune** — see [section 2](#2-managed-installer-mecm--intune) |
| `Enabled:Update Policy No Reboot` | 16 | Update Policy without Rebooting | Live updates with `CiTool.exe` |
| `Enabled:Allow Supplemental Policies` | 17 | Allow Supplemental Policies | Keeps the multiple-policy model working |
| `Disabled:Runtime FilePath Rule Protection` | 18 | Disable Runtime FilePath Rule Protection | ON by default in Audit and Enforce. Verify FilePath allow-rule locations are writable only by trusted administrators. |
| *Template extras* — e.g. `Enabled:Inherit Default Policy` (5, reserved) | | *(from the Allow Microsoft template)* | Anything already enabled in the screened audit policy also stays |

**The one option turned OFF**

| Option | Rule # | Audit stages (Steps 2 – 5) | Enforced (Step 7) |
|---|:---:|:---:|:---:|
| `Enabled:Audit Mode` | 3 | ✅ ON — logs `3076` instead of blocking | ❌ OFF — blocks; STIG `2 / 2` |

**Options that stay OFF (never enabled)**

| Option | Rule # | Why |
|---|:---:|---|
| `Enabled:Intelligent Security Graph Authorization` | 14 | The PAW does not rely on cloud reputation |
| `Enabled:Invalidate EAs on Reboot` | 15 | Only applies to ISG extended attributes |
| `Enabled:Dynamic Code Security` | 19 | No audit mode — would enforce immediately on .NET dynamic code |
| `Enabled:Revoked Expired As Unsigned` | 20 | Kept off per the STIG guide |

> [!TIP]
> `0_1_validate_base_policy.ps1` enables missing baseline options, including option 18. The harvester requires option 18 in the active Audit revision and preserves all other screened options when it removes Audit Mode.

---

## 2. Managed Installer (MECM / Intune)

> [!IMPORTANT]
> **Option 13 (`Enabled:Managed Installer`) is ON in every stage of this guide** because this environment distributes software with **MECM**, and can also use **Intune**. Turning the option on in the App Control policy is only **half** of the feature. Until a managed installer is designated on the device through an **AppLocker `ManagedInstaller` rule collection**, the option is present but **inert**.

### 2.1 How It Works

- An AppLocker `ManagedInstaller` rule names the installer binaries you trust (for example the MECM client or the Intune Management Extension).
- When one of them runs, Windows tags every file it, and its child processes, write to disk with an *origin claim* extended attribute: `$KERNEL.SMARTLOCKER.ORIGINCLAIM`.
- With Option 13 in the policy, App Control allows a tagged file to run **without a per-app rule**, unless a deny rule matches it.
- So MECM- or Intune-deployed software keeps working under the enforced policy **without** re-running the audit → merge cycle for every package.

### 2.2 Configure MECM as the Managed Installer

MECM configures itself as a managed installer **automatically only when you deploy one of its built-in App Control policies**. This guide deploys a **custom** policy with `CiTool.exe`, so pick one of these options:

| Option | How | Notes |
|---|---|---|
| **A — client install property** *(recommended)* | Install or repair the client with **`CCMSetup.exe MANAGEDINSTALLER=1`** (add it to your client push / task-sequence command line) | Sets `ccmsetup.exe` and `client.msi` as managed installers |
| **B — built-in audit policy alongside** | MECM console → **Assets and Compliance → Endpoint Protection → App Control for Business → Create Application Control Policy** → mode **Audit Only** → deploy to the PAW collection | An *audit-only* base policy never blocks, so it does not intersect with your enforced custom policy. MECM still configures itself as managed installer. |

> [!NOTE]
> The MECM client binaries are Microsoft-signed, so the *Allow Microsoft* template already lets the client itself run. The managed-installer setting is what extends that trust to the software MECM **installs**.

### 2.3 Configure Intune as the Managed Installer (optional)

1. **Intune admin center → Endpoint security → App Control for Business → Managed installer** tab → **Create**.
2. Set **Enable Intune Managed Extension as Managed Installer** = **Enabled**, assign it to the PAW device group, and create. Delivery can take up to ~30 minutes.
3. If MECM is already the managed installer, Intune's AppLocker policy **merges** with it. Intune can't designate MECM; set that up from MECM (2.2).

> [!CAUTION]
> When Intune merges its managed-installer AppLocker policy into an **existing** AppLocker policy, any rule collection set to **NotConfigured with an empty rule set** becomes *enforced with one dummy rule* and can block sign-in or boot. Remove empty `NotConfigured` collections from your existing AppLocker policy first.

### 2.4 Verify the Managed Installer

`0_pre-flight.ps1` reports all of this for you (section 9 of its output). To check by hand:

```powershell
# AppLocker ManagedInstaller rule collection present in the effective policy
([xml](Get-AppLockerPolicy -Effective -Xml)).AppLockerPolicy.RuleCollection | Where-Object Type -eq 'ManagedInstaller'
# Both AppLocker components must be RUNNING (if not: appidtel.exe start -mionly)
sc.exe query appidsvc; sc.exe query AppLockerFltr
# A file installed by the managed installer carries the origin claim
fsutil.exe file queryEA 'C:\Program Files\<App>\<app>.exe'    # look for $KERNEL.SMARTLOCKER.ORIGINCLAIM
```

> [!WARNING]
> - **Only files written *while* the managed installer runs are tagged.** Apps installed before MECM or Intune became the managed installer have no origin claim, and must be allowed by the audit capture (Steps 3 – 5) like any other app.
> - **Don't rely on the managed installer for boot-critical binaries, services, or drivers.** The origin check may not be available early in boot. Give those explicit Publisher, file, or hash rules.
> - Managed-installer trust is based on **how a file arrived**, not on who signed it. Anything your MECM/Intune admins deploy will run.

---

## 3. Plan Your Run

### 3.1 Decide What Runs and What Doesn't

| Decide | Lab example | Where it matters |
|---|---|---|
| **Approved apps** — every app, tool, extension, and updater the PAW needs | PowerShell 7, VS Code (+ extensions), Azure CLI, WinDirStat, WSL Ubuntu 26.04 | Install **before** Step 2; run them in Steps 3 and 5 |
| **Block-test app** *(optional)* — installed, never launched during the audit | Firefox (left installed on purpose) | `-ExcludedAppPattern`; launched only in Step 8.4 |
| **WSL needed?** | Yes | `0_1_validate_base_policy.ps1 -AllowWSL` |
| **Admin-only folders to allow wholesale** *(optional)* | `C:\Program Files\Microsoft SDKs\Azure\CLI2\*` (az CLI loads different native modules per command and per upgrade) | `-AdditionalFolderRules` on script 4 |
| **Managed installer** | MECM (+ Intune) | [Section 2](#2-managed-installer-mecm--intune) |

### 3.2 Prerequisites Checklist

- ✅ Windows 11 Enterprise 24H2 or later (tested on 25H2) with `CiTool.exe`; no legacy `SiPolicy.p7b`.
- ✅ **App Control Policy Wizard** installed (2.8+) only if following the legacy manual route.
- ✅ An **elevated** PowerShell 7 or Windows PowerShell 5.1 session.
- ✅ Scripts copied to the PAW: `scripts\` → `C:\WDAC-Scripts\` (they run in PowerShell 7 or Windows PowerShell 5.1).
- ✅ Every approved app **installed and first-run setup completed** (for example, a WSL distro's first-launch user creation).
- ✅ A VM checkpoint / backup to roll back to (Step 0.1).

> [!TIP]
> If the copied scripts are blocked (Mark of the Web), unblock them once with `Get-ChildItem C:\WDAC-Scripts -Recurse | Unblock-File`. Alternatively, run `Set-ExecutionPolicy -Scope Process Bypass` in the elevated window.

### 3.3 Parameters You May Set

All parameters **default to empty or off**, so the scripts run unchanged on a PAW that has none of the lab's apps. A folder that doesn't exist is skipped with a warning, and an empty pattern skips its check.

| Parameter | Scripts | Lab value | Purpose |
|---|---|---|---|
| `-ExcludedAppPattern` | 0, 0_1, 4, 6 | `'Mozilla\|Firefox'` | Regex for the block-test app. Script 0 lists its background tasks/services; scripts 4 and 6 **stop** if it appears in the policy. |
| `-AllowWSL` | 0_1 | set | Removes the 6 WSL deny rules from the recommended block list |
| `-AdditionalFolderRules` | 4 | `'C:\Program Files\Microsoft SDKs\Azure\CLI2\*'` | FilePath allow rules for admin-writable-only folders |
| `-CILogSizeMB` | 0 | `100` (default) | Minimum CodeIntegrity log size |
| `-NoConfirm` | 1, 4, 6 | not set | Deploys without the Y/N prompt (MECM, scheduled tasks). See the IMPORTANT note in §4. |

Full list: [Appendix A](#appendix-a--script-parameter-reference).

---

## 4. Scripts at a Glance — Run Order

> **Using the harvester?** Follow the [Wizard-free run](#wizard-free-standalone-run) instead of the legacy Wizard conversion and enforcement steps in this table and §§7–9.

Run in this order from `C:\WDAC-Scripts\`, in PowerShell 7 or Windows PowerShell 5.1, always **elevated**.

> [!IMPORTANT]
> **Scripts 1, 4 and 6 ask before they deploy a policy to this device.** After their checks pass, and before anything is compiled, each prints in **yellow** what it is about to apply: policy name, version, GUID, mode and effect. Then it waits for `Continue? [Y/N]`.
> - **Y** applies the policy at once with `CiTool --update-policy`, without a reboot.
> - **N**, or no valid answer after three tries, stops the script. Nothing is compiled, archived or deployed.
>
> Read the summary before you answer. At **script 6** it means that from then on, every file the policy doesn't allow is **blocked**.
>
> **For unattended runs (MECM, a scheduled task), add `-NoConfirm`.** The summary is still printed and recorded in the transcript. A non-interactive session without `-NoConfirm` stops before changing anything. The shared prompt lives in `WDAC-Confirm.ps1`, so keep it next to the scripts.

| # | Step | Script / action | What it does | Success looks like |
|:---:|---|---|---|---|
| 1 | 0.3 – 0.4 | `0_pre-flight.ps1` | Folders, transcript, ConfigCI, baseline STIG, Smart App Control state, CI log ≥ 100 MB, managed-installer readiness, block-test app background components | No `STOP:`; baseline recorded |
| 2 | 1 | 🖱️ **Wizard** | Creates `C:\WDAC\Source\Base-Audit.xml` | File exists |
| 3 | **1.1** | **`0_1_validate_base_policy.ps1`** | Validates and fixes the Wizard output (format, options incl. 13, block lists, `-AllowWSL`), with a compile test | `PASSED` |
| 4 | 2 | `1_compile_and_deploy.ps1` | Stamps v1, asks **Y/N**, compiles, deploys, writes `AuditRoundStart.txt` | `OperationResult 0` |
| 5 | 2 | `2_audit_policy_activation.ps1` | STIG, CiTool inventory, Event `3099` | UMCI `1`; 3099 present |
| 6 | 3 | 🔄 **Reboot**, run every app | Generates `3076` events | Apps ran |
| 7 | 4.1 | `3_capture_ciaudit_events.ps1` (+ `Export-CIEventEvidence.ps1`) | Previews and exports `PAW-Audit-3076.evtx`; evidence CSV/MD | Export count = live count |
| 8 | 4.2 | 🖱️ **Wizard** | `.evtx` → `C:\WDAC\Source\Events-Allow.xml` | File exists |
| 9 | 4.3 | `3_1_validate_winevent_rules.ps1` | Sanitizes event rules and removes unsigned file-name rules (compile + merge test) | `PASSED` |
| 10 | 5 | `4_merge_audit_base_and_events_policies.ps1` | Merges, cleans options, stamps v2, asks **Y/N**, deploys, writes `ScreenStart.txt` | `OperationResult 0` |
| 11 | 5 | 🔄 **Reboot**, run every app again | Screening | Apps ran |
| 12 | 5 | `5_audit_merged_events.ps1` | Counts new `3076`; prepares `Base-Enforce.xml` | `0` new events (or `-AcceptRemaining`) |
| 13 | 6 | 🖱️ **Wizard** | Audit Mode **OFF** in `Base-Enforce.xml` | Saved |
| 14 | 7 | `6_enforce_policy.ps1` | Gate (only Audit Mode off), stamps v3, asks **Y/N**, compiles, deploys. With `-PrepareOnly`, it stops after the gate and a compile test (GPO guide, nothing deployed). | `PRE-DEPLOYMENT CHECK PASSED`; `OperationResult 0` (or `PREPARED`) |
| 15 | 8.1 | `7_DISA_STIG_CHECK.ps1` | V-243450 / V-243451 with their meaning, plus the effective policy (name, version, GUID, mode) | **`2 (ENFORCING) / 2 (ENFORCING)` PASS** |
| 16 | 8.2 | `8_validate_multipolicy_layout.ps1` | `.cip` layout, CiTool, Event `3099` | `IsEnforced` / `IsAuthorized` `True` |
| 17 | 8.3 – 8.4 | 🔄 **Reboot**; `Get-Blocked_CI_Events.ps1` / `Export-CIEventEvidence.ps1 -EventId 3077` | Positive test + block test | Approved apps work; block-test app logged as `3077` |
| 18 | 8.5 *(optional)* | `New-WDACRunReport.ps1` | One self-contained HTML report of the whole run (STIG history, policies, FilePath verdicts, managed installer, every 3076/3077) | Report written to `C:\WDAC\Logs\` |

**Quick start (copy, set `$Block`, and run line by line):**

```powershell
Set-Location C:\WDAC-Scripts                 # PowerShell 7 or Windows PowerShell 5.1
$Block = ''                                  # regex for your block-test app, e.g. 'Mozilla|Firefox'; '' = none

.\0_pre-flight.ps1 -ExcludedAppPattern $Block
#   >>> Step 1: Wizard -> C:\WDAC\Source\Base-Audit.xml
.\0_1_validate_base_policy.ps1 -ExcludedAppPattern $Block          # add -AllowWSL if WSL must keep working
.\1_compile_and_deploy.ps1
.\2_audit_policy_activation.ps1
#   >>> Step 3: reboot, run every app you need
.\3_capture_ciaudit_events.ps1
.\Export-CIEventEvidence.ps1 -EvtxPath 'C:\WDAC\Events\PAW-Audit-3076.evtx'
#   >>> Step 4.2: Wizard -> C:\WDAC\Source\Events-Allow.xml
.\3_1_validate_winevent_rules.ps1
.\4_merge_audit_base_and_events_policies.ps1 -ExcludedAppPattern $Block   # optional: -AdditionalFolderRules 'C:\Program Files\<App>\*'
#   >>> Step 5: reboot, run every app again
.\5_audit_merged_events.ps1
#   >>> Step 6: Wizard -> Audit Mode OFF in Base-Enforce.xml
.\6_enforce_policy.ps1 -ExcludedAppPattern $Block
.\7_DISA_STIG_CHECK.ps1
.\8_validate_multipolicy_layout.ps1
#   >>> Step 8.3 / 8.4: reboot, test approved apps, launch the block-test app
.\Export-CIEventEvidence.ps1 -EventId 3077 -StartTime (Get-Date).AddMinutes(-30)
.\New-WDACRunReport.ps1 -BlockTestPattern $Block              # optional: -NotesMarkdown 'C:\WDAC\Logs\My-Run-Notes.md'
```

> [!TIP]
> **Looping:** if the screening (row 12) shows new `3076` events for an app you need, repeat rows **7 → 12** (export → Wizard → sanitize → merge → screen) before Step 6.

---

## 5. Phase 1 — Prepare (Step 0)

### Step 0.1 — Take a Safety Checkpoint (Hyper-V host)

```powershell
# Elevated pwsh on the Hyper-V host
Checkpoint-VM -Name 'PAW01' -SnapshotName 'Pre-WDAC-Manual-Walkthrough'
Get-VMCheckpoint -VMName 'PAW01' | Select-Object Name, CreationTime
```

> [!TIP]
> On physical hardware, take a full backup or make sure you can reach the PAW's recovery options (F8 / Advanced Boot Options stays enabled through Option 9).

### Step 0.2 — Persistent PowerShell Direct Session *(optional)*

PowerShell Direct works over the VMBus even when the guest firewall blocks WinRM. Keep the session open; don't run `Remove-PSSession`.

```powershell
# Elevated pwsh on the Hyper-V host
$Cred = Get-Credential -UserName 'admin@example.local' -Message 'Enter PAW Administrator Password'
$PAWSession = New-PSSession -VMName 'PAW01' -Credential $Cred -Name 'PAW-WDAC-Session'
Copy-Item -ToSession $PAWSession -Path '<path>\scripts' -Destination 'C:\WDAC-Scripts' -Recurse
```

Run every command below **on the PAW**: inside `Enter-PSSession -Session $PAWSession`, or in an elevated window on its desktop next to the Wizard.

### Steps 0.3 – 0.4 — Pre-Flight (`0_pre-flight.ps1`)

```powershell
.\0_pre-flight.ps1 -ExcludedAppPattern $Block
```

| Section | What it does | Expect |
|---|---|---|
| 1 – 4 | Admin check; creates `C:\WDAC\{Source,Compiled,Events,Logs}`; starts a transcript in `C:\WDAC\Logs\`; loads ConfigCI; confirms `CiTool.exe` | No `STOP:` |
| 5 | Baseline STIG + Smart App Control state | `0 / 0`, or `2 / 1` on builds with platform policies |
| 6 – 7 | `SiPolicy.p7b` check; CiTool inventory | `False`; only `IsSystemPolicy = True` policies |
| 8 | Raises the CodeIntegrity log to ≥ `-CILogSizeMB` (100 MB) | "raised" or "no change needed" |
| 9 | **Managed-installer readiness**: MECM `CcmExec`, Intune IME, AppLocker `ManagedInstaller`, `AppIDSvc`, `AppLockerFltr` | Configured, or a yellow reminder pointing to [section 2](#2-managed-installer-mecm--intune) |
| 10 | Scheduled tasks and services of the block-test app | A list (or `0 / 0` if the app isn't installed) |

> [!WARNING]
> **Install every approved app now, and finish each first-run setup now**, before Step 2 starts the audit window. One-time installer noise otherwise ends up in your rules. **Don't launch the block-test app** at any point before Step 8.4.

> [!NOTE]
> The Windows default CodeIntegrity log is **1 MB (~200 events)** and circular. A single audit round can overwrite its own earlier events before Step 4.1 exports them, which is why section 8 raises it.

---

## 6. Phase 2 — Baseline Audit Policy (Steps 1 – 2)

### Step 1 — App Control Policy Wizard: Create `Base-Audit.xml`

> [!NOTE]
> **Or start from the shared policy kit** in [`../policy/`](../policy/), the same base the GPO deployment uses: copy `Base-Audit.xml` and `PolicyGuid.txt` into `C:\WDAC\Source\` and check them against `SHA256SUMS.txt` ([policy/README.md](../policy/README.md)), then skip the Wizard steps below and continue with Step 1.1. The kit already has Audit Mode, UMCI, Managed Installer and both Microsoft block lists. Two things to know:
> - **Option 18 is on by default.** Step 1.1 enables it if missing. The Audit and Enforce revisions keep it, so verify every FilePath allow-rule folder is writable only by trusted administrators (see [GPO README §3.2](../gpo/README.md#32-one-policy-kit-four-enclaves)).
> - **The kit denies WSL and MSBuild**, like the Wizard's block lists below (`-AllowWSL` in Step 1.1 lifts the WSL deny).

1. Launch the **App Control Policy Wizard** → **Policy Creator** → **Base Policy**.
2. Keep **Multiple Policy Format** (default) → choose **Allow Microsoft Mode**.
3. **Policy Name:** `PAW-WDAC-Audit-Baseline` · **File Path:** `C:\WDAC\Source\Base-Audit.xml` → **Next**.
4. On **Policy Rules**, click **+ Advanced Options** and set:

| Wizard rule option | Setting | Why |
|---|:---:|---|
| Audit Mode | ✅ ON | Log `3076` without blocking while the allow list is built |
| User Mode Code Integrity (UMCI) | ✅ ON | Required for **V-243451** |
| Allow Supplemental Policies | ✅ ON | Multiple-policy model and future supplemental policies |
| Disable Script Enforcement | ✅ ON | Keeps PowerShell in `FullLanguage` |
| Unsigned System Integrity Policy | ✅ ON | Deploy `.cip` without a code-signing certificate |
| Update Policy without Rebooting | ✅ ON | Live updates with `CiTool.exe` |
| Advanced Boot Options Menu | ✅ ON | F8 recovery menu |
| Require WHQL | ✅ ON | WHQL-signed kernel drivers (STIG) |
| Boot Audit on Failure *(Advanced)* | ✅ ON | Failing boot-critical driver → audit instead of BSOD |
| **Managed Installer** | ✅ **ON** | **Trust software deployed by MECM / Intune** ([section 2](#2-managed-installer-mecm--intune)) |
| Intelligent Security Graph (ISG) | ❌ OFF | No cloud reputation on a PAW |
| Dynamic Code Security *(Advanced)* | ❌ OFF | No audit mode; enforces immediately |
| Treat Revoked as Unsigned *(Advanced)* | ❌ OFF | Off per the STIG guide |
| Disable Runtime FilePath Rule Protection *(Advanced)* | ✅ ON | Disables the runtime ACL check; FilePath allow-rule folders must be admin-only |
| Invalidate EAs on Reboot *(Advanced)* | ❌ OFF | ISG only |
| Hypervisor-protected Code Integrity (HVCI) | ❌ OFF | Configured at the OS/VBS level, not in this XML |

5. **Next** → on **File Rules**, check **both**:
   - ✅ **Merge with Recommended User Mode Block Rules** (known bypass tools / LOLBins)
   - ✅ **Merge with Recommended Kernel Mode Block Rules** (vulnerable drivers)
6. **Next** to build. The Wizard may also compile a `.cip` next to the XML; it isn't used (Step 2 compiles its own).

> [!WARNING]
> **The Recommended User Mode Block Rules deny WSL.** They contain 6 deny rules covering every version of `bash.exe`, `lxrun.exe`, `LxssManager.dll`, `wsl.exe`, `wslconfig.exe`, and `wslhost.exe`. A deny **always beats an allow**, so WSL would be blocked once enforced no matter what the audit captures. If the PAW needs WSL, run Step 1.1 with **`-AllowWSL`**. Linux code *inside* WSL isn't governed by App Control, which is why Microsoft blocks WSL on locked-down devices. Allowing it is a deliberate trade-off.

> [!TIP]
> **Building a new baseline *without* these two block lists, on a device that already has this policy?** Follow [WDAC-POLICY-REBASE.md](WDAC-POLICY-REBASE.md). It covers both modes (Audit or Enforce) and both delivery methods (GPO or local).

### Step 1.1 — Validate the Wizard Output (`0_1_validate_base_policy.ps1`)

```powershell
.\0_1_validate_base_policy.ps1 -ExcludedAppPattern $Block              # add -AllowWSL if WSL must work
.\0_1_validate_base_policy.ps1 -ReportOnly                             # preview only; change nothing
```

| Check | Result |
|---|---|
| `PolicyType = Base Policy` and `PolicyID = BasePolicyID` (Multiple Policy Format) | `FAIL` → `STOP:` (recreate in the Wizard) |
| The other required options (0, 2, 3, 6, 9, 10, 11, **13**, 16, 17) | Missing → `FIX` (turned ON) |
| The 4 forbidden options (14, 15, 19, 20) | Present → `FIX` (turned OFF) |
| Option 18 *Disabled:Runtime FilePath Rule Protection* | Missing → `FIX` (turned ON); `WARN` to check allow-rule folder permissions |
| Both recommended block lists merged | `WARN` if a scenario has no deny rules |
| 6 WSL deny rules | `WARN`, or `FIX` (removed) with `-AllowWSL` |
| `-ExcludedAppPattern` already matches the base policy | `WARN` (scripts 4/6 would stop on a false positive) |

Before changing anything it saves `Base-Audit.wizard-original-<timestamp>.xml`, then proves the result with a real compile. If that compile fails, the original is restored. It never calls `CiTool.exe`. Findings go to `C:\WDAC\Logs\Base-Audit-Validate-<timestamp>.csv`.

### Step 2 — Stamp, Compile, and Deploy the Baseline (`1_compile_and_deploy.ps1`, `2_audit_policy_activation.ps1`)

```powershell
.\1_compile_and_deploy.ps1
.\2_audit_policy_activation.ps1
```

**Script 1:**
1. Stamps `PAW-WDAC-Audit-Baseline` / `PAW-AUDIT-BASE-v1` / the next date-based version (e.g. `2026.10.23.1`, printed as *"Policy version …"*), with no `-ResetPolicyID`.
2. Saves the GUID to `C:\WDAC\Source\PolicyGuid.txt`.
3. Compiles `C:\WDAC\Compiled\{PolicyID}.cip` and keeps an archive copy.
4. Deploys with `CiTool.exe --update-policy`.
5. Writes the **audit window start** to `C:\WDAC\Events\AuditRoundStart.txt`. If an older start file exists, it's kept as `AuditRoundStart.previous-<timestamp>.txt`.

**Verify the script 1 output:** `PolicyType` = `Base Policy`, `PolicyID` = `BasePolicyID`, and `RuleOptions` includes `Enabled:Audit Mode`, `Enabled:UMCI`, `Enabled:Managed Installer`, `Enabled:Allow Supplemental Policies`, `Enabled:Boot Audit On Failure`, `Disabled:Script Enforcement`, `Enabled:Update Policy No Reboot`, and `Enabled:Unsigned System Integrity Policy`.

**Script 2:** UMCI = `1` (KMCI `1`, or still `2` if platform policies enforced it already); CiTool shows `PAW-WDAC-Audit-Baseline` at the version script 1 printed, with `IsAuthorized True`; Event **3099** *"Refreshed and activated Code Integrity policy … PAW-WDAC-Audit-Baseline"*. The 3099 query retries for ~10 s, because the event can land a moment after script 1 finishes.

> [!NOTE]
> In CiTool output, `IsEnforced = True` means *the policy is active*, not that it is in enforce mode. The mode is what `Win32_DeviceGuard` reports.

---

## 7. Phase 3 — Capture What Your Apps Need (Steps 3 – 4)

### Step 3 — 🔄 Reboot, Then Run Every Application You Need

1. **Reboot** the PAW. `AuditRoundStart.txt` survives the reboot. Re-open an elevated window afterwards, and re-create `$PAWSession` if you use it.
2. **Run everything the PAW must keep doing**: every app, admin tool, CLI, editor and its extensions, browser and plug-ins, and **update checks**. Open real files and use the features that load extra DLLs or helpers.
3. **Wait a few minutes** so services, scheduled tasks, sync agents, and updaters run too.
4. 🚫 **Don't launch the block-test app.** An app that never runs logs no `3076`, gets zero rules, and is blocked in Step 8.

> [!WARNING]
> **Background components of the block-test app still run.** A browser's scheduled updater or default-browser agent can log `3076` events without anyone opening the browser. Step 0 lists them (`-ExcludedAppPattern`). **Don't add those rows in Step 4.2.** Scripts 4 and 6 stop if the pattern reaches the policy anyway.

> [!TIP]
> Microsoft-signed software (Windows, PowerShell 7, VS Code, WSL, the MECM client) is already allowed by the *Allow Microsoft* template and usually logs **no** `3076`. That's expected, not a capture failure.

### Step 4.1 — Export Time-Boxed Events (`3_capture_ciaudit_events.ps1`)

```powershell
.\3_capture_ciaudit_events.ps1
.\Export-CIEventEvidence.ps1 -EvtxPath 'C:\WDAC\Events\PAW-Audit-3076.evtx'     # audit-trail CSV + Markdown
```

Script 3:
1. Previews the unique files behind every `3076` since `AuditRoundStart.txt`.
2. Exports **only `3076` + `3089`** from that window to `C:\WDAC\Events\PAW-Audit-3076.evtx`.
3. Reads the export back and compares its `3076` count with the live log.

The evidence script writes **every event** (time, record ID, file, process, signer/issuer, signing levels, hashes, policy) to `C:\WDAC\Logs\CI-Evidence-3076-<timestamp>.csv/.md`.

> [!NOTE]
> Each `3076` should come with at least one `3089` (signature details, joined by ActivityId). A `3089` whose publisher is `Unknown` means the file is **unsigned**, so it can only get a **Hash** rule.

### Step 4.2 — App Control Policy Wizard: Convert Events to `Events-Allow.xml`

1. Wizard → **Policy Editor** → **Convert Event Logs to a Policy** → **Parse Log File(s)** → `C:\WDAC\Events\PAW-Audit-3076.evtx` → **Next**.
2. For each row you want to allow, choose the **Rule Type** and click **Add Allow Rule**:

| File | Rule type |
|---|---|
| Signed, from a publisher you trust (survives updates) | **Publisher** |
| Signed, and you want it tighter | **FilePublisher** (only if the file has version info) |
| Unsigned, in an **admin-writable-only** folder (e.g. `C:\Program Files\<App>\`) | **Path**, or leave it out and cover the folder with `-AdditionalFolderRules` in Step 5 (survives updates) |
| Unsigned, anywhere else | **Hash** (breaks when the file updates) |
| Unsigned, as **File attributes** | 🚫 **Don't use.** Step 4.3 removes these rules (see below). |
| The block-test app or its updater | 🚫 **Don't add** |
| A row you don't recognize | Don't add — investigate first |

3. **Next** → save as **`C:\WDAC\Source\Events-Allow.xml`**.

> [!NOTE]
> **Check where the Wizard actually saved it.** It can write the converted policy to **`%USERPROFILE%\Documents\EventLogPolicy_<timestamp>.xml`** instead; the timestamp in the name is **UTC**. The final screen lists the real output location. If so, copy the newest one into place by hand:
> ```powershell
> Get-ChildItem "$env:USERPROFILE\Documents\EventLogPolicy_*.xml" | Sort-Object LastWriteTime | Select-Object -Last 1 |
>     Copy-Item -Destination 'C:\WDAC\Source\Events-Allow.xml'
> ```
> The file is typed as a *Supplemental Policy* whose `BasePolicyID` is your base. That's expected: the Step 5 merge keeps the base's type, GUID, and name. Ignore any `.cip` the Wizard lists next to it.

> [!CAUTION]
> Never compile or deploy `Events-Allow.xml` on its own. Two base policies intersect, and this one would block Windows. It is only an input for the merge in Step 5. **Sanitize it first (Step 4.3).**

> [!TIP]
> - **Hash rules break on every update** of that file. For an app that installs hundreds of files into an **admin-writable-only** folder (for example `C:\Program Files\<App>\`), add a FilePath rule in Step 5 with `-AdditionalFolderRules`.
> - Unsigned files in **user-writable** folders (for example VS Code extensions under `%USERPROFILE%\.vscode`) can't use FilePath rules. Re-capture them after the extension updates.

### Step 4.3 — Sanitize the Event-Derived Rules (`3_1_validate_winevent_rules.ps1`)

```powershell
.\3_1_validate_winevent_rules.ps1                          # sanitize in place (a timestamped backup is kept)
.\3_1_validate_winevent_rules.ps1 -ReportOnly              # preview; change nothing
.\3_1_validate_winevent_rules.ps1 -AllowPublisherFallback  # see the warning in Appendix A first
.\3_1_validate_winevent_rules.ps1 -BaseXml C:\WDAC\Source\Base-Enforce.xml   # a later round (§11 Option D)
```

> [!IMPORTANT]
> **Unsigned file-name rules are removed.** The Wizard's *File attributes* rule for an unsigned file (*"Allow <file> by file attributes"*) uses only its file name, description and product name, with no signer, path or hash. Such a rule would let **any** file carrying those names run from **any** folder, Downloads included, and those values are easy to fake. Script 3_1 removes them and lists each one in the findings. Cover those files with a FilePath rule or `-AdditionalFolderRules` in Step 5 instead, then confirm in the screening that nothing is missing. To keep them anyway, pass `-KeepFileNameRules`; they are then reported as warnings.

It checks every rule against what `Merge-CIPolicy` / `ConvertFrom-CIPolicy` accept. It repairs what is safe to repair, removes what can't be compiled, and proves the result with a real compile **and** a merge-and-compile with `Base-Audit.xml` in a temporary folder. Only then does it update `Events-Allow.xml`. It never calls `CiTool.exe`.

| Check | Result |
|---|---|
| Rule with no identifying attribute (`FileAttrib` without `FileName`/`InternalName`/`FileDescription`/`ProductName`/`PackageFamilyName`/`Hash`/`FilePath`) | **Removed** — the `invalid file rule with ID …` error |
| Empty attribute values (`Hash=""`) — compile alone but break the merge | Stripped; rule re-evaluated |
| Hash not hex, not 40/64 characters, or combined with other attributes | **Removed** |
| Invalid `MinimumFileVersion` / `MaximumFileVersion` (3-part versions are fixed) | **Removed** / **Fixed** |
| Duplicate IDs; IDs not matching the schema pattern | Duplicate removed; ID renamed (references follow) |
| Signer with no/invalid `CertRoot`, empty publisher/issuer, missing `CertEKU` | Signer **removed** (an empty publisher must never widen trust) |
| Signer whose every `FileAttrib` was invalid | **Removed** (or kept with `-AllowPublisherFallback`) |
| Dangling or duplicate references; unknown/duplicate options | **Removed** |
| Unreferenced rules; remaining schema complaints | **Warning** |

Findings are tagged `FIXED` / `REMOVED` / `WARN` and saved to `C:\WDAC\Logs\Events-Allow-Sanitize-<timestamp>.csv`. On `PASSED`, go to Step 5. If a rule you need was removed, re-add that file in the Wizard as **Publisher** or **Hash** and re-run.

---

## 8. Phase 4 — Merge and Screen (Step 5)

### Step 5 — Merge, Deploy, Screen (`4_merge_audit_base_and_events_policies.ps1`, `5_audit_merged_events.ps1`)

```powershell
.\4_merge_audit_base_and_events_policies.ps1 -ExcludedAppPattern $Block
#   optional: -AdditionalFolderRules 'C:\Program Files\<App>\*', 'C:\Program Files\<Other>\*'
```

**Script 4:**
1. Merges the base, `-BaseXml` (default `Base-Audit.xml`) (**first**) + `Events-Allow.xml` (**second**) → `Base-Audit-Merged.xml`. For a later round, the base is `Base-Enforce.xml` (§11 Option D).
2. Adds FilePath rules for `-AdditionalFolderRules`, skipping, with a warning, any folder that doesn't exist or that standard users can write to.
3. Re-asserts the ON options (0, 2, 3, 6, 9, 10, 11, **13**, 16, 17, **18**) and strips the OFF options (14, 15, 19, 20).
4. Stamps `PAW-WDAC-Audit-Merged` / `PAW-AUDIT-MERGED-v2` / the next date-based version, higher than everything known (e.g. `2026.10.23.2`), and saves `C:\WDAC\Compiled\PAW-WDAC-Audit-Merged_v<version>.xml` next to the `.cip` archive.
5. **Gate:** no uncompilable `FileAttrib`, same GUID, Audit Mode / Supplemental / Boot Audit ON, block-test app absent.
6. Compiles, deploys, writes `C:\WDAC\Events\ScreenStart.txt`, and shows the STIG values and CiTool inventory.

Check its output: `MatchesBaseline`, `AuditModeOn`, `SupplementalOn`, and `BootAuditOn` = `True`; `ExcludedAppInPolicy` = `False`.

**Then 🔄 reboot, run every app again** (the same set as Step 3, including update checks), wait a few minutes, and screen:

```powershell
.\5_audit_merged_events.ps1                    # count new 3076; when clean, prepare Base-Enforce.xml
.\5_audit_merged_events.ps1 -AcceptRemaining   # every remaining event is for an app you intend to block
.\5_audit_merged_events.ps1 -Overwrite         # replace an existing, different Base-Enforce.xml without asking
```

| Result | Meaning / next step |
|---|---|
| ✅ `New 3076 events since screening started: 0` + `Base-Enforce.xml prepared` | Allow list complete → Step 6 |
| ⚠️ `NOT ready to enforce: N new 3076 event(s)` | Nothing copied. Inspect them with the `Export-CIEventEvidence.ps1 -StartTime …` command it prints. For apps you need, loop Steps 4 → 5. If **every** event is for the block-test app (or its updater), re-run with `-AcceptRemaining`. |

If a different `Base-Enforce.xml` already exists, script 5 **never overwrites it silently**. It asks (default: a timestamped `Base-Enforce_<yyyyMMdd-HHmmss>.xml`), and chooses the timestamped copy automatically in non-interactive sessions.

---

## 9. Phase 5 — Enforce (Steps 6 – 7)

### Step 6 — App Control Policy Wizard: Switch Audit → Enforce

1. Wizard → **Policy Editor** → **Edit Policy XML File** → `C:\WDAC\Source\Base-Enforce.xml` (or the newest `Base-Enforce_<timestamp>.xml` script 5 named) → **Next**.
   - **Policy Name / Policy ID:** leave them unchanged. They are only friendly labels. Script 6 stamps `PAW-WDAC-Enforced` / `PAW-ENFORCED-v3` / the next date-based version, and the `PolicyID` GUID, which must stay the same, isn't editable on this screen.
   - **New Save Location:** leave it blank. The Wizard then saves next to the original in `C:\WDAC\Source\`, often as `Base-Enforce_v10.0.0.0.xml`, and may already raise `VersionEx`. Both are fine.
2. On **Policy Rules** (**+ Advanced Options**):
   - ❌ **Audit Mode → OFF**: the **only** toggle you change.
   - Leave everything else exactly as it is. Verify that these stay ✅ ON: **Managed Installer**, Boot Audit on Failure, UMCI, Allow Supplemental Policies, Disable Script Enforcement, Unsigned System Integrity Policy, Update Policy without Rebooting, Advanced Boot Options Menu, Require WHQL.
3. **Next** past **File Rules** without re-checking the block-list boxes (those rules are already in the XML) → **Next** to save. A version-suffixed file name (e.g. `Base-Enforce_v10.0.0.0.xml`) is fine; script 6 uses the newest `Base-Enforce*.xml`.

> [!NOTE]
> Script 6 also deletes Audit Mode itself and stops if any *other* screened option went missing. This Wizard pass is a visual review, not a hard dependency.

### Step 7 — Gate, Stamp, Compile, and Enforce (`6_enforce_policy.ps1`)

```powershell
.\6_enforce_policy.ps1 -ExcludedAppPattern $Block
```

1. Uses the newest `Base-Enforce*.xml` and compares it with the **screened** `Base-Audit-Merged.xml`.
2. Requires option 18 in the screened Audit policy. Keeps options 0, 2, 6, 9, 10, 11, **13**, 16, 17, **18** ON and turns 3, 14, 15, 19, 20 OFF.
3. Stamps `PAW-WDAC-Enforced` / `PAW-ENFORCED-v3` / the next date-based version, higher than the screened audit policy (e.g. `2026.10.23.3`).
4. **Gate:** no bad `FileAttrib`; same GUID; `PolicyID = BasePolicyID`; **Audit Mode is the only option turned off**; UMCI, Boot Audit, and Supplemental ON; block-test app absent.
5. Compiles, records the `.cip` SHA-256, and deploys live.

When it replaces an older `Base-Enforce.xml`, it first keeps that one as `C:\WDAC\Compiled\PAW-WDAC-Enforced_v<its version>.xml`.

> [!TIP]
> **This device stays in Audit while the GPO guide deploys the policy?** Run `.\6_enforce_policy.ps1 -PrepareOnly -ExcludedAppPattern $Block`. It does steps 1–4 (Audit Mode OFF, options, name, version, gate) and a compile **test** in a temporary folder, then stops. `Base-Enforce.xml` is ready for `1_GPO_build_packages.ps1`. Nothing is compiled into `C:\WDAC\Compiled`, nothing is deployed, and there is no Y/N prompt, because the device doesn't change.

Expected output when the gate passes:

```text
PRE-DEPLOYMENT CHECK PASSED: Policy is Enforce-ready and Multi-Policy compliant!
Audit Mode is the ONLY option turned off. Options that stay ENABLED in the enforced policy:
  Disabled:Script Enforcement
  Enabled:Advanced Boot Options Menu
  Enabled:Allow Supplemental Policies
  Enabled:Boot Audit On Failure
  Enabled:Inherit Default Policy
  Enabled:Managed Installer
  Enabled:UMCI
  Enabled:Unsigned System Integrity Policy
  Enabled:Update Policy No Reboot
  Required:WHQL
```

`OnlyAuditModeTurnedOff : True` with an empty `OtherOptionsTurnedOff` is the proof. If the script stops with *"these screened options are missing from Base-Enforce.xml"*, nothing was compiled or deployed. Turn those options back ON in the Wizard (Step 6) and re-run. If they are options this guide requires OFF, re-run script 4 and re-screen.

---

## 10. Phase 6 — Verify (Step 8)

### 8.1 — Official DISA STIG Check (`7_DISA_STIG_CHECK.ps1`)

```powershell
.\7_DISA_STIG_CHECK.ps1
```

The check reads `Win32_DeviceGuard` and shows each value with its meaning: `0 (OFF)`, `1 (AUDIT)` or `2 (ENFORCING)`. Only `2` passes. The report has six sections, so the result can be explained, not just read:

| Section | Shows |
|---|---|
| **SYSTEM** | Computer and domain, Windows release and build, time checked (with UTC offset), uptime and last boot, who is logged on, who ran the check, PowerShell version |
| **STIG RESULTS** | One row per finding: Vulnerability ID, STIG ID, CAT, what it checks, `Win32_DeviceGuard` property, value, result |
| **FINDINGS** | One block per finding: what it checks, when it passes, which policies produce the value, the effect now, and the next step for an open finding |
| **ORGANIZATION POLICIES** | Base and supplemental policies: name, version, mode, scope, status, policy ID; per base policy its `.cip` file and numbered rule options |
| **WINDOWS BUILT-IN POLICIES** | Microsoft's own policies with mode and scope (e.g. the Driver Policy and Smart App Control) |
| **RESULT** | One line with both values and verdicts, and the effective organization policy |

Abridged output (Audit, the state after the GPO switch):

```text
 SYSTEM
   Computer    PAW01 (example.local)                   Checked     2026-10-24 02:47:43 (UTC+02:00)
   Windows     Windows 11 Enterprise 26H1 (28000)                   Uptime      0 d 7 h 30 min (boot 2026-10-23 19:17)
   Logged on   EXAMPLE\admin (Active, since 10/23/2026 7:19 PM)    PowerShell  7.6.8 (Core) C:\Program Files\PowerShell\7\pwsh.exe

 STIG RESULTS   Win32_DeviceGuard: 0 = OFF, 1 = AUDIT, 2 = ENFORCING - only 2 passes
   Vuln ID   STIG ID         CAT  Checks       Win32_DeviceGuard property                    Value          Result
   --------  --------------  ---  -----------  --------------------------------------------  -------------  --------------------
   V-243450  WPAW-00-001050  II   Kernel mode  CodeIntegrityPolicyEnforcementStatus          2 (ENFORCING)  PASS (Not a Finding)
   V-243451  WPAW-00-001060  II   User mode    UsermodeCodeIntegrityPolicyEnforcementStatus  1 (AUDIT)      OPEN FINDING

 V-243451 | WPAW-00-001060 | CAT II | User-mode code integrity (UMCI)                       1 (AUDIT)      OPEN FINDING
   Passes when     a base policy with option 0 (Enabled:UMCI) ON and option 3 (Enabled:Audit Mode) OFF is active
   Effect now      AUDIT - Event 3076 records what would be blocked; nothing is blocked
   In AUDIT        PAW-WDAC-GPO-Audit v2026.10.24.3 {75AFC1CF-...} - organization base policy, Audit Mode ON
   Next step       turn option 3 (Enabled:Audit Mode) OFF in the organization base policy and deploy the enforced version.

 RESULT   2 / 1 = ENFORCING / AUDIT   V-243450 PASS   V-243451 OPEN FINDING   (1 open finding)
 Policy   PAW-WDAC-GPO-Audit v2026.10.24.3 (AUDIT) {75AFC1CF-5372-491A-80CA-7BBB694F0A00}
```

Once enforced, both rows read `2 (ENFORCING)  PASS (Not a Finding)`, and V-243451's block names the organization policy that delivers it.

### 8.2 — Multi-Policy Layout, CiTool Inventory, Event 3099 (`8_validate_multipolicy_layout.ps1`)

Expect `{PolicyID}.cip` in `CiPolicies\Active\`, `SiPolicy.p7b` = `False`, and CiTool `PAW-WDAC-Enforced` at the version script 6 printed, with `IsEnforced` / `IsAuthorized` `True`. Event 3099 should show the activation.

### 8.3 — 🔄 Positive Test: Everything You Need Still Works

1. **Reboot**, then run every approved app (the Step 3 set, including update checks).
2. `$ExecutionContext.SessionState.LanguageMode` → `FullLanguage`.
3. Check for unexpected blocks:

```powershell
.\Export-CIEventEvidence.ps1 -EventId 3077 -StartTime (Get-Date).AddMinutes(-30)
```

Anything you need that shows up as `3077` → [section 11](#11-rollback-and-fix-forward) (fix-forward).

### 8.4 — 🚫 Negative Test: Prove Enforcement With the Block-Test App

Launch the block-test app (double-click it, or `& 'C:\Path\To\App.exe'`). Expected:
- The app does not start. Toast: *"Your organization used App Control for Business to block this app."*
- PowerShell: *"An Application Control policy has blocked this file."*
- Event **3077**: `.\Get-Blocked_CI_Events.ps1`, or the evidence command above for a CSV with hashes and signer.

### 8.5 — Run Report *(optional)* (`New-WDACRunReport.ps1`)

```powershell
.\New-WDACRunReport.ps1 -BlockTestPattern $Block      # add -NotesMarkdown <file> to append your own run notes
```

The report is **one self-contained HTML file**: inline CSS, no scripts, no external resources, light/dark aware and printable. It's written to `C:\WDAC\Logs\WDAC-Run-Report-<timestamp>.html`, and collects:

| Section | Content |
|---|---|
| STIG values | Current `Win32_DeviceGuard`, plus every reading found in the `C:\WDAC\Logs` transcripts (the stage-by-stage progression) |
| Policies | Active custom policies (CiTool); each XML stage (Audit Mode, Managed Installer, counts, options, SHA-256); every compiled `.cip` |
| FilePath rules | Every FilePath rule, with whether Windows will **honor** it: admin-only ✅, user-writable ❌, or runtime check disabled in that policy ⚠️ |
| Managed installer | MECM client, Intune IME, AppLocker `ManagedInstaller` collection, AppIDSvc, AppLockerFltr |
| Script findings | Latest `0_1_validate_base_policy` and `3_1_validate_winevent_rules` CSVs |
| Events | Every audit `3076` (from the exported `.evtx`), screening `3076`, and enforced `3077`. Rows matching `-BlockTestPattern` are marked *expected*; everything else is flagged for review. |
| Artifacts | `C:\WDAC\Source` / `Events` file inventory with SHA-256, and the log list |

> [!TIP]
> Keep the evidence files (`C:\WDAC\Logs\CI-Evidence-*.csv/.md`, the run report, transcripts, and `C:\WDAC\Compiled\*.cip` hashes) as your STIG audit package.

---

## 11. Rollback and Fix-Forward

The policy is unsigned and has `Enabled:Update Policy No Reboot`, so every option below applies live.

### Option A — Fix-Forward: Back to Audit Mode Without Removing the Policy

Stamp `Base-Audit-Merged.xml` with the next date-based version, which is always above the enforced one, and apply it. Then capture the new app with **Option D** and enforce again; script 6 picks an even higher version.

```powershell
Set-Location C:\WDAC-Scripts                                  # the folder that holds WDAC-Version.ps1
. .\WDAC-Version.ps1
$RollbackXml = 'C:\WDAC\Source\Base-Audit-Merged.xml'
$PolicyGuid  = (Get-Content -LiteralPath 'C:\WDAC\Source\PolicyGuid.txt' -Raw).Trim()
$CipFile     = Join-Path 'C:\WDAC\Compiled' "$PolicyGuid.cip"
$Known       = @(Get-WdacActivePolicyVersion $PolicyGuid) + @(Get-WdacVersionsFromArchive -Name 'PAW-WDAC-Audit-Baseline', 'PAW-WDAC-Audit-Merged', 'PAW-WDAC-Enforced') + @(Get-WdacVersionsFromGpoPackages $PolicyGuid)
$Version     = (Get-WdacNextVersion -Known $Known).Versions[0]   # e.g. 2026.10.24.1
Set-CIPolicyVersion -FilePath $RollbackXml -Version $Version -ErrorAction Stop
ConvertFrom-CIPolicy -XmlFilePath $RollbackXml -BinaryFilePath $CipFile -ErrorAction Stop
& "$env:SystemRoot\System32\CiTool.exe" --update-policy $CipFile -json
```

### Option B — Remove the Custom Policy

```powershell
$PolicyGuid = (Get-Content -LiteralPath 'C:\WDAC\Source\PolicyGuid.txt' -Raw).Trim()
& "$env:SystemRoot\System32\CiTool.exe" --remove-policy $PolicyGuid -json
```

### Option C — Restore the Hyper-V Checkpoint (host)

```powershell
Restore-VMCheckpoint -VMName 'PAW01' -Name 'Pre-WDAC-Manual-Walkthrough' -Confirm:$false
```

### Option D — Add Applications Later (Another Audit Round)

Use this when the PAW is already enforced, or its policy comes from the GPO guide, and new applications need rules.

> [!IMPORTANT]
> **Merge into the current reference policy, `Base-Enforce.xml`, not the baseline.** It holds every rule added since Step 1: the first round's event rules and any rule you added in the Wizard at Step 6 (for example a FilePath rule). Script 4 merges into `Base-Audit.xml` by default, and that file has none of them. Pass **`-BaseXml C:\WDAC\Source\Base-Enforce.xml`** to scripts 3_1 and 4. Script 4 switches Audit Mode back on, and refuses a base that isn't this policy's GUID.

1. **Put the PAW in Audit:** locally with Option A. *(A PAW whose policy comes from the GPO guide follows that guide instead: demote the OU (GPO README §11.2) and screen with `5_1_GPO_harvest_audit_events.ps1` (GPO README §9, §11.1).)* Install the new applications.
2. **Back up** `C:\WDAC\Source` and `C:\WDAC\Events`, then **open a new audit window**. Keep the old start time and write the current one:

   ```powershell
   $Start = 'C:\WDAC\Events\AuditRoundStart.txt'
   Copy-Item -LiteralPath $Start -Destination "C:\WDAC\Events\AuditRoundStart.previous-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"
   (Get-Date).ToString('o') | Set-Content -LiteralPath $Start
   ```

3. **Run every new application** (Step 3), then export: `.\3_capture_ciaudit_events.ps1` and `.\Export-CIEventEvidence.ps1 -EvtxPath 'C:\WDAC\Events\PAW-Audit-3076.evtx'` (Step 4.1).
4. **Wizard** (Step 4.2) → `Events-Allow.xml`. Add Publisher or FilePublisher rules for signed files. Leave out the rows in admin-writable-only folders that a folder rule will cover (unsigned files there would become Hash rules).
5. **Sanitize and merge against the reference policy:**

   ```powershell
   .\3_1_validate_winevent_rules.ps1 -BaseXml C:\WDAC\Source\Base-Enforce.xml
   .\4_merge_audit_base_and_events_policies.ps1 -BaseXml C:\WDAC\Source\Base-Enforce.xml -ExcludedAppPattern $Block -AdditionalFolderRules 'C:\Program Files\<App>\*'
   ```

6. **Screen** with `.\5_audit_merged_events.ps1` (Step 5). When it's clean, either:
   - **enforce on this PAW** with Steps 6–7, or
   - **if the GPO guide deploys the policy and this device stays in Audit**, run `.\6_enforce_policy.ps1 -PrepareOnly -ExcludedAppPattern $Block`, then build and publish an Enforce package from it (`1_GPO_build_packages.ps1 -Mode Enforce -EnforceXml C:\WDAC\Source\Base-Enforce.xml`, `2_GPO_create_gpos.ps1 -Mode Enforce`). Step 1 asks Y/N, because no `5_1` screening of the published Audit version stands behind it (GPO README §6.2).

   Script 5 writes the screened copy as `Base-Enforce_<timestamp>.xml`; script 6 uses the newest `Base-Enforce*.xml`.

> [!NOTE]
> To remove the **managed installer** itself, clear the managed-installer AppLocker policy from the device (and disable the Intune managed-installer policy, if used).

### Option E — Rebuild the Baseline From Scratch (Rebase)

Use this option when the base policy itself must change, not just its allow list. For example: a new Wizard baseline without the Recommended User Mode and Kernel Mode Block Rules.

Follow **[WDAC-POLICY-REBASE.md](WDAC-POLICY-REBASE.md)**. It:
- takes the device out of GPO scope;
- deploys the new baseline in Audit;
- rebuilds the allow list with Steps 3 – 8.

It offers two routes: **Route A** gives the policy a new GUID, and every step is in Microsoft's documentation. **Route B** keeps the current GUID, but one of its steps is a direct XML edit that no documentation describes.

---

## 12. Troubleshooting and Lessons Learned

| Symptom | Cause | Fix |
|---|---|---|
| Baseline reads `2 / 1`, not `0 / 0` | Microsoft platform policies (Smart App Control *Evaluation*, driver blocklist) are already active | Expected. Record it; the target is still `2 / 2`. |
| Fewer `3076` events than expected, or early ones missing | CodeIntegrity log is 1 MB and circular | Script 0 raises it to 100 MB; re-run the audit round |
| WSL works in audit but would be blocked when enforced (or `3076` for `wsl.exe` keeps appearing in screening) | Recommended User Mode Block Rules **deny** WSL; deny beats allow | `0_1_validate_base_policy.ps1 -AllowWSL`, then redeploy from Step 2 |
| `3076` events for the block-test app although it was never opened | Its scheduled updater or agent ran | Don't add those rows; `-AcceptRemaining` in Step 5 once every remaining event is for that app |
| Script 2 shows no Event 3099 | Event not flushed yet | Script 2 retries ~10 s; re-run it |
| `There is invalid file rule with ID "ID_FILEATTRIB_…"` | Wizard FilePublisher rule for a file with no version info | Step 4.3 (`3_1_validate_winevent_rules.ps1`); re-add as Publisher or Hash |
| An app breaks after its update (e.g. a CLI with many native modules) | Hash rules no longer match | `-AdditionalFolderRules` for its admin-only folder, or re-capture |
| FilePath allow rule covers a user-writable location | Option 18 disables the runtime ACL check; the path rule may apply even though standard users can write there | Do not deploy that rule as-is. Restrict write access, or replace it with a Publisher or Hash rule. Legacy script 4 skips new folder rules it detects as user-writable. |
| The harvester reports that the active Audit revision lacks option 18 | The current revision predates the new default | Follow the [Audit upgrade instructions](#wizard-free-standalone-run); redeploy and screen before enforcing. |
| MECM/Intune-deployed app blocked | Managed installer not configured, or the app was installed before it was | [Section 2](#2-managed-installer-mecm--intune); check the origin claim with `fsutil file queryEA` |
| PowerShell in `ConstrainedLanguage` | Script enforcement on | Keep Option 11 (`Disabled:Script Enforcement`) |
| `Merge-CIPolicy` added `Dynamic Code Security` / ISG | Option unioning from the event policy | Script 4 strips the OFF list automatically |
| VS Code extension stops working after it auto-updates | Unsigned native module in a user-writable folder had a Hash rule | Re-capture (Steps 3 – 5) or add a supplemental policy |

---

## Appendix A — Script Parameter Reference

| Script | Parameters (default) |
|---|---|
| `0_pre-flight.ps1` | `-CILogSizeMB` (`100`) · `-ExcludedAppPattern` (`''`) |
| `0_1_validate_base_policy.ps1` | `-BaseXml` (`C:\WDAC\Source\Base-Audit.xml`) · `-AllowWSL` · `-ExcludedAppPattern` (`''`) · `-ReportOnly` |
| `1_compile_and_deploy.ps1` | `-NoConfirm` |
| `2_audit_policy_activation.ps1` | — |
| `3_capture_ciaudit_events.ps1` | — |
| `3_1_validate_winevent_rules.ps1` | `-EventsXml` (`C:\WDAC\Source\Events-Allow.xml`) · `-BaseXml` (`C:\WDAC\Source\Base-Audit.xml`) · `-ReportOnly` · `-AllowPublisherFallback` ⚠️ trusts **every** file from a publisher whose file rules were all invalid — use only deliberately · `-KeepFileNameRules` ⚠️ keeps unsigned file-name rules, which match in any folder |
| `3_2_harvest_audit_policy.ps1` | `-Mode Harvest\|DeployAudit\|Enforce` (`Harvest`) · `-NoConfirm` · Harvest only: `-ReportOnly`, `-ExcludedAppPattern` (`''`), `-AllowPublisherFallback` (requires interactive approval) |
| `4_merge_audit_base_and_events_policies.ps1` | `-BaseXml` (`C:\WDAC\Source\Base-Audit.xml`; a later round: `Base-Enforce.xml`) · `-AdditionalFolderRules` (`@()`) · `-ExcludedAppPattern` (`''`) · `-NoConfirm` |
| `5_audit_merged_events.ps1` | `-AcceptRemaining` · `-Overwrite` |
| `6_enforce_policy.ps1` | `-ExcludedAppPattern` (`''`) · `-NoConfirm` · `-PrepareOnly` (prepare and check `Base-Enforce.xml` only, without compiling or deploying, for the GPO guide) |
| `WDAC-Confirm.ps1` *(helper, dot-sourced by 1, 4, 6)* | `Confirm-WdacChange`: the yellow Y/N prompt. Identical to the copy in `..\gpo\scripts\`. |
| `7_DISA_STIG_CHECK.ps1` | — (run it on the PAW, elevated). The same file is in `scripts\` and `..\gpo\scripts\`: it proves the STIG result of either flow. |
| `8_validate_multipolicy_layout.ps1` | — |
| `Get-Blocked_CI_Events.ps1` | — (last 15 min of `3077`) |
| `Export-CIEventEvidence.ps1` | `-EvtxPath` · `-StartTime` (default: `AuditRoundStart.txt`) · `-EventId` (`3076` \| `3077`) · `-OutCsv` / `-OutMd` (default: `C:\WDAC\Logs\CI-Evidence-<id>-<timestamp>.*`) |
| `New-WDACRunReport.ps1` | `-OutHtml` (default: `C:\WDAC\Logs\WDAC-Run-Report-<timestamp>.html`) · `-Title` · `-BlockTestPattern` (`''`) · `-NotesMarkdown` · `-EnforcedSince` (default: time the enforced `.cip` archive was written) |

Files the scripts produce:

| Path | Written by | Purpose |
|---|---|---|
| `C:\WDAC\Source\Base-Audit.xml` / `.wizard-original-*.xml` | Wizard / 0_1 | Baseline (and its pre-fix backup) |
| `C:\WDAC\Source\PolicyGuid.txt` | 1 | The one GUID for every revision |
| `C:\WDAC\Source\Events-Allow.xml` / `.original-*.xml` | Wizard / 3_1 | Event rules (and pre-sanitize backup) |
| `C:\WDAC\Source\Base-Audit-Merged.xml` | Harvester or legacy script 4 | Next Audit candidate |
| `C:\WDAC\Source\Base-Enforce*.xml` | Harvester or legacy scripts 5 / Wizard / 6 | Enforcement candidate |
| `C:\WDAC\Compiled\PAW-WDAC-*_v*.cip` and matching `.xml` | Harvester deployment, 1, 4, 6 | Versioned policy binaries and the exact XML that produced each binary |
| `C:\WDAC\Compiled\{GUID}.cip` | 1, 4, 6 | Working binary used by the baseline and legacy deploy scripts; not the active Windows copy |
| `C:\WDAC\Harvest\<run>\` and `latest.json` | Harvester | Evidence, scratch files, backups and the latest non-preview deployment record |
| `C:\WDAC\Events\AuditRoundStart.txt`, `ScreenStart.txt` | 1, 4, harvester `DeployAudit` | Legacy audit / screening timestamps; the harvester uses the current boot and verified activation |
| `C:\WDAC\Events\PAW-Audit-3076.evtx` | 3 | Time-boxed `3076` + `3089` export for the Wizard |
| `C:\WDAC\Logs\*` | Pre-flight, validation and evidence scripts | Transcripts, findings CSVs and exported event evidence |

## Appendix B — PowerShell 7 and Windows PowerShell 5.1

There is **one** script set, in `scripts\`, and every script runs in both editions (elevated). Where the editions differ, the script handles it:
1. **ConfigCI:** Windows PowerShell 5.1 loads it natively; PowerShell 7 loads it through the Windows PowerShell compatibility layer (`Import-Module ConfigCI -UseWindowsPowerShell`).
2. **FilePath rules in script 4** (`-AdditionalFolderRules`): 5.1 calls `New-CIPolicyRule` / `Merge-CIPolicy` directly; PowerShell 7 runs them in a nested `powershell.exe`, because ConfigCI rule objects don't survive the compatibility layer. The paths go in as script-block arguments, never as command text.
3. **XML** is read with `XmlDocument.Load()` / `[IO.File]::ReadAllText()`, which decode UTF-8 without a BOM correctly in both editions (5.1's `Get-Content` would assume ANSI).
4. **ASCII-only** source, so 5.1 reads the files correctly without a BOM.

Until December 2026 the repo had a second copy of every script for Windows PowerShell 5.1 in `scripts\pwsh_5.1\`; they were merged into this one set, with the same behavior per edition. `7_DISA_STIG_CHECK.ps1`, `WDAC-Version.ps1` and `WDAC-Confirm.ps1` are identical to the copies in `..\gpo\scripts\`.
## Appendix C — Agent Handover and Audit Log Protocol

When an agent takes over (or for the follow-on **Multi-Policy GPO Deployment Guide**):

1. **Persistent session:** connect with `New-PSSession -VMName 'PAW01' -Credential (Get-Credential 'admin@example.local')` and never remove it. An agent running *on* the PAW instead must stop before each reboot and resume from its log.
2. **Complete audit trail:** keep a transcript (`C:\WDAC\Logs\Agent-Transcript-<timestamp>.log`) plus an append-only Markdown log of every command, its timestamp and reason, before/after policy versions and hashes, and the `Win32_DeviceGuard` / CiTool results.
3. **No unapproved reboots or destructive actions:** never reboot, reset `PolicyID` GUIDs, or overwrite authored XML files without explicit confirmation.
4. **GPO follow-on:** the built-in *Deploy App Control for Business* GPO setting only supports legacy single-policy `SiPolicy.p7b`. The follow-on guide deploys the validated `C:\WDAC\Compiled\{PolicyID}.cip` (and any supplemental `.cip`) with a **Group Policy startup or scheduled script + `CiTool.exe --update-policy`** from a UNC share on `example.local`.
