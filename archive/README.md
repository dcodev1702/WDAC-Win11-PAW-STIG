# Archive

Superseded material, kept for reference and for its history. **Don't start here:** the current solution is in [`../standalone/`](../standalone/README.md) (one device) and [`../gpo/`](../gpo/README.md) (Group Policy), both described in the [repo README](../README.md).

| Folder | What it is | Superseded by |
|---|---|---|
| [wizard-walkthrough/](wizard-walkthrough/README.md) | The original how-to: App Control Policy Wizard, a **single-policy-format** `SiPolicy.p7b`, and the built-in *Deploy App Control* GPO setting, with screenshots | [standalone/](../standalone/README.md) (multiple-policy format, scripts) and [gpo/](../gpo/README.md) (script inside the GPO, `CiTool.exe`) |
| [poc_policy/](poc_policy/) | The proof-of-concept policy XML used by the original walkthrough | The policy kit in [`../policy/`](../policy/) |
| [evidence-2026-10/](evidence-2026-10/) | The October 2026 record of the standalone script flow on the lab PAW: walkthrough log, HTML report, 3076 / 3077 event evidence, script hashes | Re-run the standalone flow, or the GPO proving ground ([gpo/README.md §13](../gpo/README.md#13-proving-it)) |

> [!NOTE]
> The evidence and the original walkthrough name the lab's users, hosts and domain. Keep that in mind before you share this folder outside the lab.
