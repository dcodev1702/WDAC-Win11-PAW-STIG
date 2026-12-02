# Portable Policy Kit

One App Control base policy for every enclave (domain and OU) whose PAWs come from the same image. Copy the three files into `C:\WDAC\Source` on each enclave's reference device, check the hashes, then run the GPO flow. The steps and the guards are in [GPO README §3.2](../gpo/README.md#32-one-policy-kit-four-enclaves).

| File | Content | Use |
| --- | --- | --- |
| `Base-Audit.xml` | `2026.11.22.1`, Audit Mode ON | The common base of all four enclaves. Step 1 builds the first Audit package from it (`1_GPO_build_packages.ps1 -Mode Audit`). |
| `PolicyGuid.txt` | `{352CC1A2-5D94-4B47-890E-122AB8C73BAF}` | The same policy GUID in every enclave. Step 1 stops when a source XML carries another GUID. |
| `SHA256SUMS.txt` | | SHA-256 of the two files above. Step 1 reports whether `C:\WDAC\Source\Base-Audit.xml` is still the kit's file. |

Each enclave makes its own `Base-Enforce.xml`. `5_1_GPO_harvest_audit_events.ps1` turns the Audit events of that enclave's reference device into rules (`Base-Audit-Merged.xml`, published as the next Audit version). When a screening finds nothing left to allow, it writes `Base-Enforce.xml`. Neither file belongs in the kit.

## What the base contains

- **Options:** Unsigned System Integrity Policy, UMCI, Audit Mode, Advanced Boot Options Menu, Boot Audit On Failure, Inherit Default Policy, Update Policy No Reboot, Allow Supplemental Policies, Managed Installer, Required:WHQL, Disabled:Script Enforcement, and **option 18, Disabled:Runtime FilePath Rule Protection**. Every step keeps the options exactly as the base has them; only Audit Mode is switched for Enforce.
- **Deny rules:** Microsoft's recommended driver block rules and user-mode block rules, including `MSBuild.exe`, `MSBuild.dll` and `Microsoft.Build.dll`.
- **Allow rules for the shared tooling:** VMware Tools, Tenable Nessus, OpenSSL, HID ActivClient, DoD PKE InstallRoot, Splunk Universal Forwarder and Veeam, by publisher, file attributes, hash and folder path.

**Option 18 and the FilePath rules.** With option 18, Windows honors a FilePath rule on any folder, also one standard users can write to. Anyone who can write a file into such a folder can then run it, also under Enforce. Every FilePath rule folder must therefore be admin-only in the image. `0_GPO_pre-flight.ps1` checks the folders on the reference device and `5_GPO_validate_endpoint.ps1` on each endpoint, and they warn per folder that standard users can write to.

No rule names a user profile, and the kit contains no lab user, computer or domain name. Step 1's portability gate refuses any policy that has such a rule.

Prove the kit and the flow in any domain, without changing anything, with [`../gpo/tests/Test-WdacGpoPortability.ps1`](../gpo/tests/Test-WdacGpoPortability.ps1).
