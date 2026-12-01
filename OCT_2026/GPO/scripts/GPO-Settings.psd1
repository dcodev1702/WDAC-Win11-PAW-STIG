# GPO-Settings.psd1 - settings shared by every script in this folder (steps 0 - 6 and 5_1).
#
# Purpose:   one place per enclave for the target OU, the two GPO names, the policy name prefix, the endpoint task
#            interval, the CodeIntegrity log size and the working folders. Initialize-WdacGpo (WDAC-GPO-Common.ps1)
#            reads it with Import-PowerShellDataFile, so it must stay a data-only .psd1: literals and comments, no
#            commands or variables. Step 1 writes PolicyNamePrefix and CILogSizeMB into each package it builds.
# Overrides: edit the values once here. A script parameter with the same name overrides a setting for that run:
#            -TargetOU (steps 0, 2 - 6, 5_1), -AuditGpoName / -EnforceGpoName (steps 2 - 6, 5_1) and
#            -TaskIntervalHours (step 2). The other settings have no parameter.
# Checks:    an empty PolicyNamePrefix, WdacRoot or GpoRoot, two equal GPO names, or a CILogSizeMB that is not a whole
#            number from 20 to 10240 stops every step with nothing changed. An empty TaskIntervalHours / CILogSizeMB
#            becomes 4 / 500.
#
# File:      GPO-Settings.psd1
# Step:      settings for every step of the GPO flow (not copied to the endpoints)
# Authors:   dcodev1702 (co-author: Claude Opus 5.5)
# Created:   2026-10-23
# Updated:   2026-12-01
# Requires:  Windows PowerShell 5.1 or PowerShell 7 (Import-PowerShellDataFile)
# Repo:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2 (OCT_2026/GPO/scripts)
# Docs:      https://github.com/dcodev1702/STIG-WDAC-WIN11-25H2/blob/main/OCT_2026/GPO/README.md (section 3.1)
@{
    # Target OU (distinguished name). Leave empty to use the OU of the computer that runs the scripts. It must be an OU
    # (not a container such as CN=Computers) of this computer's domain, or the steps that use it stop.
    TargetOU          = ''

    # The two GPOs. Leave empty to name them after the target OU ('<OU name> - AppControl Audit' / '<OU name> - AppControl Enforce');
    # a name set here wins. Both are linked to the target OU; only one link is enabled at a time (3_GPO_set_mode.ps1).
    AuditGpoName      = ''
    EnforceGpoName    = ''

    # Friendly-name prefix stamped into the packaged policies (shown by CiTool and Event 3099 on the endpoints).
    PolicyNamePrefix  = 'PAW-WDAC-GPO'

    # The endpoint scheduled task re-runs the deployment every N hours (it also runs about 1 minute after Group Policy
    # creates it). Written into the GPO by step 2.
    TaskIntervalHours = 4

    # Minimum size of the Microsoft-Windows-CodeIntegrity/Operational log on every device the GPOs reach (Windows default: 1 MB,
    # which holds a few hundred events). The endpoint script raises it to this size and never lowers it, so the audit events that
    # 5_1_GPO_harvest_audit_events.ps1 reads are not overwritten. Whole megabytes, 20 - 10240.
    CILogSizeMB       = 500

    # Working folders of the fully configured reference device (layout of C:\WDAC\config\README.md). Source\ holds the
    # policy kit and the files 5_1 writes.
    WdacRoot          = 'C:\WDAC'

    # This effort's folder: scripts, Packages\, Harvest\ and Logs\ (transcripts and result CSVs).
    GpoRoot           = 'C:\WDAC\GPO'
}
