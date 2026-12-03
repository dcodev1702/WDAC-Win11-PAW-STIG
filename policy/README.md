# Portable Policy Kit

One App Control base policy for standalone PAWs and for enclaves (domains and OUs) whose PAWs share an image. Copy the three files to `C:\WDAC\Source` on the standalone PAW or each GPO reference PAW. Verify the SHA-256 hashes against `SHA256SUMS.txt` before editing the working copies. Then follow the [standalone runbook](../standalone/README.md#wizard-free-standalone-run) or the [GPO guide](../gpo/README.md#32-one-policy-kit-four-enclaves).

| File | Content | Use |
| --- | --- | --- |
| `Base-Audit.xml` | `2026.11.22.1`, Audit Mode ON | The common base of all four enclaves. Step 1 builds the first Audit package from it (`1_GPO_build_packages.ps1 -Mode Audit`). |
| `PolicyGuid.txt` | `{352CC1A2-5D94-4B47-890E-122AB8C73BAF}` | The same policy GUID in every enclave. Step 1 stops when a source XML carries another GUID. |
| `SHA256SUMS.txt` | | SHA-256 of the two files above. Step 1 reports whether `C:\WDAC\Source\Base-Audit.xml` is still the kit's file. |

Each enclave makes its own `Base-Enforce.xml`. `5_1_GPO_harvest_audit_events.ps1` turns the Audit events of that enclave's reference device into rules (`Base-Audit-Merged.xml`, published as the next Audit version). When a screening finds nothing left to allow, it writes `Base-Enforce.xml`. Neither file belongs in the kit.

## What the base contains

- **Options:** Unsigned System Integrity Policy, UMCI, Audit Mode, Advanced Boot Options Menu, Boot Audit On Failure, Inherit Default Policy, Update Policy No Reboot, Allow Supplemental Policies, Managed Installer, Required:WHQL, Disabled:Script Enforcement, and **option 18, Disabled:Runtime FilePath Rule Protection**. Both deployment paths enable option 18 by default and keep it when switching from screened Audit to Enforce.
- **Deny rules:** Microsoft's recommended driver block rules and user-mode block rules, including `MSBuild.exe`, `MSBuild.dll` and `Microsoft.Build.dll`.
- **Allow rules for the shared tooling:** VMware Tools, Tenable Nessus, OpenSSL, HID ActivClient, DoD PKE InstallRoot, Splunk Universal Forwarder and Veeam, by publisher, file attributes, hash and folder path.

**Option 18 and FilePath rules.** Option 18 disables the runtime ACL check for FilePath rules; it does not change folder permissions. Before rollout, verify that standard users cannot modify any FilePath allow location, including subfolders covered by wildcards. GPO steps 0 and 5 report unsafe ACLs as warnings. Restrict write access or replace the path allow rule with a publisher or hash rule before deploying.

No rule names a user profile, and the kit contains no lab user, computer or domain name. Step 1's portability gate refuses any policy that has such a rule.

Prove the kit and the flow in any domain, without changing anything, with [`../gpo/tests/Test-WdacGpoPortability.ps1`](../gpo/tests/Test-WdacGpoPortability.ps1).
