# App Control for Business (WDAC) for Windows 11 PAWs

Lock down Windows 11 Privileged Access Workstations (PAWs) with an **enforced App Control for Business policy** (formerly WDAC) and close the two App Control findings of the **Microsoft Windows PAW STIG**. You choose how to deploy it: on **one device** with scripts, or to **an OU of PAWs** with Group Policy. Both paths start Audit-first, build the allow list from what your applications really load, and end with a STIG check that proves the result.

| STIG | Vuln ID | STIG ID | Severity | Passes when (`Win32_DeviceGuard`) |
|---|---|---|:---:|---|
| Microsoft Windows PAW STIG | **V-243450** | `WPAW-00-001050` | CAT II | `CodeIntegrityPolicyEnforcementStatus = 2` (kernel mode enforced) |
| Microsoft Windows PAW STIG | **V-243451** | `WPAW-00-001060` | CAT II | `UsermodeCodeIntegrityPolicyEnforcementStatus = 2` (user mode enforced) |

**Supported:** Windows 11 Enterprise **24H2 and later**, tested on **25H2** (build 28000). Both paths deploy a multiple-policy-format, unsigned base policy (`{GUID}.cip`) with `CiTool.exe`, which Windows 11 has had since 22H2; 22H2 and 23H2 are untested.

---

## Choose Your Deployment

| | [**Standalone**](standalone/README.md) | [**GPO**](gpo/README.md) |
|---|---|---|
| **Use it for** | One PAW, a lab device, or devices outside Active Directory | Every PAW in an OU of a domain; several enclaves (domains) from one policy |
| **Who deploys the policy** | You, on the device: the scripts run `CiTool.exe` | The device itself: a GPO startup script and scheduled task run `Deploy-WDACPolicy.ps1` as SYSTEM, which verifies the package hash and runs `CiTool.exe` |
| **How the allow list is built** | Audit → the App Control Policy Wizard converts the audit events (3076) → scripts sanitize, merge and screen them | Audit → `5_1` screens the reference PAW's audit events into rules, round after round, until nothing is left to allow (no Wizard) |
| **Starting policy** | A Wizard-built `Base-Audit.xml`, or the shared kit in [`policy/`](policy/) | The shared kit in [`policy/`](policy/) |
| **You need** | Admin rights on the device; PowerShell 7 or Windows PowerShell 5.1; the App Control Policy Wizard | A reference PAW in the target OU; RSAT Group Policy + Active Directory; GPO create and link rights |
| **Mode switch** | Scripts deploy the Audit, then the Enforce policy | Two GPOs (Audit, Enforce) linked to the OU, one link enabled at a time |
| **Undo** | Back to Audit, remove the policy, or restore a checkpoint | Publish a new package (devices never downgrade), or `6_GPO_rollback.ps1` |
| **Guide** | [standalone/README.md](standalone/README.md) | [gpo/README.md](gpo/README.md) · step-by-step [HTML how-to](gpo/docs/WDAC-GPO-Audit-to-Enforce-HowTo.html) |

Both paths end with the same proof: [`7_DISA_STIG_CHECK.ps1`](gpo/scripts/7_DISA_STIG_CHECK.ps1) reads `Win32_DeviceGuard` on the PAW and reports both findings with the policies behind them. Enforced, it reads **`RESULT 2 / 2 = ENFORCING / ENFORCING   V-243450 PASS   V-243451 PASS`**.

### Standalone at a glance

![Standalone workflow on one PAW: prepare the device and deploy an audit-mode baseline, run every application, convert the audit events into allow rules with the Wizard, merge and screen them, then enforce and verify the STIG result](standalone/images/WDAC-Config-Workflow.png)

```powershell
# elevated, on the PAW, in PowerShell 7 or Windows PowerShell 5.1; scripts from standalone\scripts
.\0_pre-flight.ps1                       # prepare the device, record its starting state
#   Wizard (or the kit in policy\) -> C:\WDAC\Source\Base-Audit.xml
.\0_1_validate_base_policy.ps1           # check and fix the baseline, prove it compiles
.\1_compile_and_deploy.ps1               # deploy the Audit baseline
.\2_audit_policy_activation.ps1          # it is active: UMCI 1, Event 3099
#   reboot, run every application
.\3_capture_ciaudit_events.ps1           # export the audit events
#   Wizard: events -> C:\WDAC\Source\Events-Allow.xml
.\3_1_validate_winevent_rules.ps1        # sanitize the event rules
.\4_merge_audit_base_and_events_policies.ps1   # merge, deploy, start screening
#   reboot, run every application again
.\5_audit_merged_events.ps1              # 0 new events -> Base-Enforce.xml
#   Wizard: Audit Mode OFF in Base-Enforce.xml
.\6_enforce_policy.ps1                   # enforce
.\7_DISA_STIG_CHECK.ps1                  # 2 / 2
.\8_validate_multipolicy_layout.ps1      # .cip layout, CiTool, Event 3099
```

The full sequence, with every Wizard screen, is in [standalone/README.md §4](standalone/README.md#4-scripts-at-a-glance--run-order).

### GPO at a glance

![GPO deployment: the reference PAW builds one package at a time from the shared policy kit and publishes it to the Audit or the Enforce GPO; endpoints in the OU deploy it themselves as SYSTEM; the reference PAW screens its audit events with 5_1 until clean, and only then is the Enforce package built from the same rules](gpo/images/WDAC-GPO-Architecture.png)

```powershell
# elevated, on the reference PAW in the target OU; scripts from gpo\scripts, kit from policy\
.\0_GPO_pre-flight.ps1
.\1_GPO_build_packages.ps1 -Mode Audit; .\2_GPO_create_gpos.ps1 -Mode Audit; .\4_GPO_validate_gpos.ps1 -Mode Audit
.\3_GPO_set_mode.ps1 -Mode Audit -GpUpdate; .\5_GPO_validate_endpoint.ps1
#   reboot, use every application, then (repeat the Audit round until CLEAN):
.\5_1_GPO_harvest_audit_events.ps1
.\1_GPO_build_packages.ps1 -Mode Enforce; .\2_GPO_create_gpos.ps1 -Mode Enforce; .\4_GPO_validate_gpos.ps1
.\3_GPO_set_mode.ps1 -Mode Enforce -GpUpdate; .\5_GPO_validate_endpoint.ps1 -BlockTestPattern 'wsl\.exe'
.\7_DISA_STIG_CHECK.ps1            # on each PAW: 2 / 2
```

The run order, every check and its expected output are in [gpo/README.md §4](gpo/README.md#4-run-order).

---

## Repository Layout

```text
README.md        <- you are here: what this is and which path to take
policy/          <- the shared policy kit: Base-Audit.xml, PolicyGuid.txt, SHA256SUMS.txt
standalone/      <- one device, no GPO
  README.md          the standalone guide (scripts + App Control Policy Wizard)
  WDAC-POLICY-REBASE.md  rebuild a device's baseline without the Microsoft block lists
  scripts/           the scripts, 0_ ... 8_ plus helpers (PowerShell 7 or Windows PowerShell 5.1)
  images/            workflow diagrams (SVG source + PNG)
gpo/             <- Group Policy: Audit -> screen -> Enforce for an OU
  README.md          the GPO guide (architecture, every check, troubleshooting)
  docs/              step-by-step HTML how-to with a sign-off checklist
  scripts/           steps 0 - 7 and 5_1, the endpoint script, settings and helpers
  tests/             tests that change nothing (simulated domains, recorded events)
  images/            architecture and screening diagrams (SVG source + PNG)
docs/            <- reference: diagnostics, resetting a policy, a Node.js install runbook
lab/             <- lab helpers: Hyper-V Windows 11 VM template, domain join script
archive/         <- superseded material, kept for reference (see archive/README.md)
```

Files shared by both paths are **byte-identical copies**: `7_DISA_STIG_CHECK.ps1`, `WDAC-Confirm.ps1` and `WDAC-Version.ps1` in `standalone/scripts` and `gpo/scripts`. The GPO portability test fails if they drift apart.

## The Policy Kit

[`policy/`](policy/) holds the base policy both paths can start from: Microsoft's recommended driver and user-mode block rules, the allow rules for the shared tooling, Audit Mode ON, one policy GUID (`{352CC1A2-5D94-4B47-890E-122AB8C73BAF}`) and its SHA-256 hashes. It names no domain, OU, computer or user, so one kit serves every enclave whose PAWs come from the same image. Copy it to `C:\WDAC\Source` on the device that builds the policy; [policy/README.md](policy/README.md) shows how to check the hashes. **Option 18** (*Disabled:Runtime FilePath Rule Protection*) is ON in the kit on purpose: every FilePath rule folder must then be admin-only in the image ([GPO README §3.2](gpo/README.md#32-one-policy-kit-four-enclaves)).

## Proven

- **GPO path:** on the lab reference PAW on 2026-12-02: Audit → screening → CLEAN → Enforce in place, known block (`wsl.exe`) blocked, STIG `2 / 2` ([gpo/README.md §13](gpo/README.md#13-proving-it)). Its tests pass in Windows PowerShell 5.1 and PowerShell 7 without changing the computer.
- **Standalone path:** walked through end to end in the lab in October 2026 (record in [archive/evidence-2026-10](archive/evidence-2026-10/)).

## More

| Folder | What's there |
|---|---|
| [docs/DIAGNOSTICS.md](docs/DIAGNOSTICS.md) | App Control diagnostics: active policies, events, rule options |
| [docs/POLICY-RESET.md](docs/POLICY-RESET.md) | Removing a policy and starting over |
| [docs/WDAC-NodeJS-GPO-Runbook.md](docs/WDAC-NodeJS-GPO-Runbook.md) | A dated lab record (May 2026): allowing Node.js installs and upgrades under App Control with a GPO |
| [lab/](lab/) | Building the Hyper-V Windows 11 VM template and joining a clone to the lab domain |
| [archive/](archive/README.md) | The original Wizard + single-policy walkthrough, the proof-of-concept policy, and the October 2026 evidence |
