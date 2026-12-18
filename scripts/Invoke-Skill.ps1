<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-email-phishing-dmarc-bimi.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal', 'Playbook')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-email-phishing-dmarc-bimi'
)

$ErrorActionPreference = 'Stop'
$SkillId = '170'
$SkillSlug = 'sec-email-phishing-dmarc-bimi'
$RepoUrl = 'https://github.com/vbc-official/sec-email-phishing-dmarc-bimi.git'

$RequiredInputs = @(
    @{ Field = 'Domain Inventory'; Detail = 'All active sending domains, subdomains, and parked/defensive domains.' },
    @{ Field = 'Authorized Senders'; Detail = 'Corporate mail (Google Workspace/M365), transactional ESPs, CRM, and ticketing senders.' },
    @{ Field = 'Current DNS Records'; Detail = 'Existing TXT records for SPF, DKIM selectors, and `_dmarc`.' },
    @{ Field = 'Reporting Mailbox'; Detail = 'Dedicated `rua`/`ruf` address or DMARC analytics service for aggregate XML reports.' }
)
$Checklist = @(
    'Complete sender inventory with assigned subdomains and DKIM selectors.',
    'Validated SPF record with <= 10 DNS lookups and single TXT entry.',
    '2048-bit aligned DKIM keys active for all authorized senders.',
    'Enforced DMARC record (`p=reject; sp=reject`) and parked-domain lockdown.'
)

$WorkflowSteps = @(
    @{ Step = 'Inventory All Legitimate Email Senders'; Actions = @('List every SaaS tool and server authorized to send mail on behalf of the domain, including support desks and billing platforms.', 'Configure custom return-path/envelope domains and dedicated subdomains (e.g., `mail.example.com`) for third-party marketing/transactional tools.') },
    @{ Step = 'Configure and Flatten SPF Records'; Actions = @('Publish a single SPF TXT record per domain ending in `-all` (hard fail) or `~all` during transition.', 'Count all `include:`, `a`, `mx`, `ptr`, and `redirect` mechanisms to guarantee total DNS lookups remain <= 10.') },
    @{ Step = 'Enable 2048-Bit DKIM Signing'; Actions = @('Generate and publish 2048-bit RSA (or Ed25519 where supported) DKIM public keys under unique selectors per sender.', 'Verify DKIM `d=` domain aligns with the visible `From:` header domain.') },
    @{ Step = 'Roll Out DMARC from Monitoring to Reject'; Actions = @('Start with `v=DMARC1; p=none; rua=mailto:dmarc@example.com; fo=1;` and review 2-4 weeks of aggregate reports.', 'Fix any unaligned legitimate senders, then step up `p=quarantine; pct=25` -> `pct=100` -> `p=reject` (with `sp=reject`).') },
    @{ Step = 'Harden Parked Domains and Optional BIMI'; Actions = @('Publish `v=spf1 -all` and `v=DMARC1; p=reject; sp=reject;` on all domains that do not send email.', 'Once DMARC is at `p=reject` (or `p=quarantine; pct=100`), optionally publish a BIMI SVG Tiny PS record with a Verified Mark Certificate (VMC).') }
)
$Rules = @(
    'SPF Lookup Cap: Maximum 10 DNS-querying mechanisms per SPF evaluation (RFC 7208).',
    'DMARC Alignment: At least one of SPF or DKIM must pass AND match the organizational domain of the `Header.From` address.',
    'Non-Sending Domain Rule: `TXT @ "v=spf1 -all"` and `TXT _dmarc "v=DMARC1; p=reject; sp=reject;"`.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Domain Spoofing Defense with SPF, DKIM, DMARC, and BIMI'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Playbook' {
        Write-Output "Playbook for $SkillSlug ($SkillId)"
        for ($i = 0; $i -lt $WorkflowSteps.Count; $i++) {
            Write-Output ("{0}. {1}" -f ($i + 1), $WorkflowSteps[$i].Step)
            foreach ($act in $WorkflowSteps[$i].Actions) { Write-Output "   - $act" }
        }
        Write-Output "Rules:"
        foreach ($r in $Rules) { Write-Output "  * $r" }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
