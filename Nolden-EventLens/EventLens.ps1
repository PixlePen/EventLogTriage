#requires -Version 5.1

<#
.SYNOPSIS
    Windows Event Log Triage mit Pattern-Erkennung, Baseline und HTML-Report.
.NOTES
    Autor: Dennis Nolden
#>

[CmdletBinding()]
param(
    [Parameter()]
    [ValidateRange(1, 720)]
    [int]$Hours = 24,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string[]]$LogName = @(
        'System',
        'Application'
    ),

    [Parameter()]
    [ValidateRange(1, 100)]
    [int]$Top = 20,

    [Parameter()]
    [string]$OutputPath = '',

    [Parameter()]
    [string]$RulesPath = '',

    [Parameter()]
    [string]$BaselinePath = '',

    [Parameter()]
    [string]$HistoryPath = '',

    [Parameter()]
    [ValidateRange(10, 5000)]
    [int]$HistoryRetention = 200,

    [Parameter()]
    [string]$BrandingImagePath = '',

    [Parameter()]
    [switch]$OpenReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Pfade
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path -Path $PSScriptRoot -ChildPath 'reports'
}

if ([string]::IsNullOrWhiteSpace($RulesPath)) {
    $RulesPath = Join-Path -Path $PSScriptRoot -ChildPath 'config\rules.json'
}

if ([string]::IsNullOrWhiteSpace($BaselinePath)) {
    $BaselinePath = Join-Path -Path $PSScriptRoot -ChildPath 'state\baseline.json'
}

if ([string]::IsNullOrWhiteSpace($HistoryPath)) {
    $HistoryPath = Join-Path -Path $PSScriptRoot -ChildPath 'state\history.json'
}

if ([string]::IsNullOrWhiteSpace($BrandingImagePath)) {
    $brandingCandidates = @(
        'assets\nolden-banner.png',
        'assets\nolden-banner.jpg',
        'assets\nolden-banner.jpeg',
        'assets\banner.png',
        'assets\banner.jpg'
    )

    foreach ($candidate in $brandingCandidates) {
        $candidatePath = Join-Path -Path $PSScriptRoot -ChildPath $candidate

        if (Test-Path -LiteralPath $candidatePath) {
            $BrandingImagePath = $candidatePath
            break
        }
    }
}

# Funktionen
function Get-ObjectPropertyValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$PropertyName,

        [Parameter()]
        [AllowNull()]
        [object]$DefaultValue = $null
    )

    if ($null -eq $InputObject) {
        return $DefaultValue
    }

    $property = $InputObject.PSObject.Properties[$PropertyName]

    if ($null -eq $property) {
        return $DefaultValue
    }

    return $property.Value
}


function Set-ObjectPropertyValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$PropertyName,

        [Parameter()]
        [AllowNull()]
        [object]$Value
    )

    $property = $InputObject.PSObject.Properties[$PropertyName]

    if ($null -eq $property) {

        $InputObject |
            Add-Member `
                -MemberType NoteProperty `
                -Name $PropertyName `
                -Value $Value
    }
    else {
        $property.Value = $Value
    }
}


function Read-JsonFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return $null
    }

    try {
        $rawContent = Get-Content `
            -LiteralPath $Path `
            -Raw `
            -Encoding UTF8

        if ([string]::IsNullOrWhiteSpace($rawContent)) {
            return $null
        }

        return (
            $rawContent |
                ConvertFrom-Json
        )
    }
    catch {
        Write-Warning (
            "JSON-Datei konnte nicht gelesen werden: $Path"
        )

        Write-Warning $_.Exception.Message

        return $null
    }
}


function Write-JsonFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Data,

        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter()]
        [ValidateRange(3, 100)]
        [int]$Depth = 12
    )

    $directory = Split-Path `
        -Path $Path `
        -Parent

    if (-not (Test-Path -LiteralPath $directory)) {

        New-Item `
            -ItemType Directory `
            -Path $directory `
            -Force |
            Out-Null
    }

    $json = $Data |
        ConvertTo-Json `
            -Depth $Depth

    $tempPath = (
        $Path + '.' + $PID + '.tmp'
    )

    try {
        $utf8NoBom = New-Object `
            System.Text.UTF8Encoding($false)

        [System.IO.File]::WriteAllText(
            $tempPath,
            $json,
            $utf8NoBom
        )

        Move-Item `
            -LiteralPath $tempPath `
            -Destination $Path `
            -Force
    }
    finally {
        if (Test-Path -LiteralPath $tempPath) {

            Remove-Item `
                -LiteralPath $tempPath `
                -Force `
                -ErrorAction SilentlyContinue
        }
    }
}


function Get-EventSeverityName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$Level
    )

    switch ($Level) {
        1 { return 'Critical' }
        2 { return 'Error' }
        3 { return 'Warning' }
        4 { return 'Information' }
        5 { return 'Verbose' }
        default { return 'Unknown' }
    }
}


function Get-ShortMessage {
    [CmdletBinding()]
    param(
        [Parameter()]
        [AllowNull()]
        [string]$Message,

        [Parameter()]
        [ValidateRange(50, 5000)]
        [int]$MaxLength = 300
    )

    if ([string]::IsNullOrWhiteSpace($Message)) {
        return '<Keine Meldung verfügbar>'
    }

    $cleanMessage = ($Message -replace '\s+', ' ').Trim()

    if ($cleanMessage.Length -le $MaxLength) {
        return $cleanMessage
    }

    return ($cleanMessage.Substring(0, $MaxLength) + '...')
}


function Get-RulePropertyValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Rule,

        [Parameter(Mandatory = $true)]
        [string]$PropertyName,

        [Parameter()]
        [AllowNull()]
        [object]$DefaultValue = $null
    )

    if ($null -eq $Rule) {
        return $DefaultValue
    }

    $property = $Rule.PSObject.Properties[$PropertyName]

    if ($null -eq $property) {
        return $DefaultValue
    }

    return $property.Value
}


function Get-NormalizedEventMessage {
    [CmdletBinding()]
    param(
        [Parameter()]
        [AllowNull()]
        [string]$Message
    )

    if ([string]::IsNullOrWhiteSpace($Message)) {
        return '<NO_MESSAGE>'
    }

    $normalized = [string]$Message


    $normalized = $normalized -replace '\s+', ' '


    $normalized = $normalized -replace `
        '\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z)?\b',
        '<TIMESTAMP>'


    $normalized = $normalized -replace `
        '\b\d{1,2}\.\d{1,2}\.\d{4}\s+\d{1,2}:\d{2}(?::\d{2})?\b',
        '<DATETIME>'


    $normalized = $normalized -replace `
        '(?i)\bPID\s*[:=]?\s*\d+\b',
        'PID=<PID>'

    $normalized = $normalized -replace `
        '(?i)\bProcess\s+ID\s*[:=]?\s*\d+\b',
        'Process ID=<PID>'

    $normalized = $normalized -replace `
        '(?i)\bProzess-?ID\s*[:=]?\s*\d+\b',
        'Prozess-ID=<PID>'


    $normalized = $normalized -replace `
        '\b0x[0-9A-Fa-f]{8,16}\b',
        '<HEX_ADDRESS>'


    return $normalized.Trim().ToLowerInvariant()
}


function Get-StringFingerprint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Text,

        [Parameter()]
        [ValidateRange(8, 64)]
        [int]$Length = 12
    )

    $sha256 = $null

    try {
        $sha256 = [System.Security.Cryptography.SHA256]::Create()

        $bytes = [System.Text.Encoding]::UTF8.GetBytes(
            $Text
        )

        $hashBytes = $sha256.ComputeHash(
            $bytes
        )

        $hashString = (
            [System.BitConverter]::ToString($hashBytes)
        ) -replace '-', ''

        $hashString = $hashString.ToUpperInvariant()

        return $hashString.Substring(
            0,
            $Length
        )
    }
    finally {
        if ($null -ne $sha256) {
            $sha256.Dispose()
        }
    }
}


function Get-PatternKey {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$LogName,

        [Parameter(Mandatory = $true)]
        [string]$Provider,

        [Parameter(Mandatory = $true)]
        [int]$EventId,

        [Parameter(Mandatory = $true)]
        [int]$Level,

        [Parameter(Mandatory = $true)]
        [string]$PatternId
    )

    $canonicalKey = (
        '{0}|{1}|{2}|{3}|{4}' -f `
            $LogName.ToLowerInvariant(),
            $Provider.ToLowerInvariant(),
            $EventId,
            $Level,
            $PatternId.ToUpperInvariant()
    )

    return (
        Get-StringFingerprint `
            -Text $canonicalKey `
            -Length 16
    )
}


function Get-TriageClassification {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Provider,

        [Parameter(Mandatory = $true)]
        [int]$EventId,

        [Parameter()]
        [AllowEmptyString()]
        [string]$PatternId = '',

        [Parameter(Mandatory = $true)]
        [int]$Level,

        [Parameter()]
        [AllowNull()]
        [string]$Message,

        [Parameter()]
        [object[]]$Rules = @()
    )


    $messageText = if ($null -eq $Message) {
        ''
    }
    else {
        [string]$Message
    }


    $orderedRules = @(
        $Rules |
            Sort-Object -Property @{
                Expression = {
                    $candidatePatternId = [string](
                        Get-RulePropertyValue `
                            -Rule $_ `
                            -PropertyName 'patternId' `
                            -DefaultValue ''
                    )

                    if (
                        [string]::IsNullOrWhiteSpace(
                            $candidatePatternId
                        )
                    ) {
                        1
                    }
                    else {
                        0
                    }
                }

                Ascending = $true
            }
    )


    foreach ($rule in $orderedRules) {

        if ($null -eq $rule) {
            continue
        }


        $enabledValue = Get-RulePropertyValue `
            -Rule $rule `
            -PropertyName 'enabled' `
            -DefaultValue $true

        try {
            $isEnabled = [System.Convert]::ToBoolean(
                $enabledValue
            )
        }
        catch {
            Write-Warning (
                'Ungültiger enabled-Wert in einer Regel. ' +
                'Regel wird standardmäßig aktiviert.'
            )

            $isEnabled = $true
        }

        if (-not $isEnabled) {
            continue
        }


        $ruleName = [string](
            Get-RulePropertyValue `
                -Rule $rule `
                -PropertyName 'name' `
                -DefaultValue '<Unnamed Rule>'
        )


        $ruleProvider = [string](
            Get-RulePropertyValue `
                -Rule $rule `
                -PropertyName 'provider' `
                -DefaultValue ''
        )

        if ([string]::IsNullOrWhiteSpace($ruleProvider)) {
            Write-Verbose (
                "Regel '$ruleName' übersprungen: Provider fehlt."
            )

            continue
        }


        $ruleEventIdValue = Get-RulePropertyValue `
            -Rule $rule `
            -PropertyName 'eventId' `
            -DefaultValue $null

        if ($null -eq $ruleEventIdValue) {
            Write-Verbose (
                "Regel '$ruleName' übersprungen: EventId fehlt."
            )

            continue
        }

        try {
            $ruleEventId = [int]$ruleEventIdValue
        }
        catch {
            Write-Warning (
                "Regel '$ruleName' besitzt eine ungültige EventId: " +
                "'$ruleEventIdValue'"
            )

            continue
        }


        $providerMatches = (
            $ruleProvider -ieq $Provider
        )

        $eventIdMatches = (
            $ruleEventId -eq $EventId
        )


        $rulePatternId = [string](
            Get-RulePropertyValue `
                -Rule $rule `
                -PropertyName 'patternId' `
                -DefaultValue ''
        )

        if ([string]::IsNullOrWhiteSpace($rulePatternId)) {
            $patternMatches = $true
        }
        else {
            $patternMatches = (
                $rulePatternId -ieq $PatternId
            )
        }


        $messageRegex = [string](
            Get-RulePropertyValue `
                -Rule $rule `
                -PropertyName 'messageRegex' `
                -DefaultValue ''
        )

        if ([string]::IsNullOrWhiteSpace($messageRegex)) {
            $messageMatches = $true
        }
        else {
            try {
                $messageMatches = (
                    $messageText -match $messageRegex
                )
            }
            catch {
                Write-Warning (
                    "Ungültiger Regex in Regel '$ruleName': " +
                    "'$messageRegex'"
                )

                $messageMatches = $false
            }
        }


        if (
            $providerMatches -and
            $eventIdMatches -and
            $patternMatches -and
            $messageMatches
        ) {

            $ruleStatus = [string](
                Get-RulePropertyValue `
                    -Rule $rule `
                    -PropertyName 'status' `
                    -DefaultValue 'Known Pattern'
            )


            $priorityValue = Get-RulePropertyValue `
                -Rule $rule `
                -PropertyName 'priority' `
                -DefaultValue 4

            try {
                $rulePriority = [int]$priorityValue
            }
            catch {
                Write-Warning (
                    "Ungültige Priority in Regel '$ruleName'. " +
                    'Standardwert 4 wird verwendet.'
                )

                $rulePriority = 4
            }


            $ruleReason = [string](
                Get-RulePropertyValue `
                    -Rule $rule `
                    -PropertyName 'reason' `
                    -DefaultValue 'Matched custom rule.'
            )


            return [PSCustomObject]@{
                Status   = $ruleStatus
                Priority = $rulePriority
                Reason   = $ruleReason
                RuleName = $ruleName
            }
        }
    }


    switch ($Level) {

        1 {
            return [PSCustomObject]@{
                Status   = 'High Priority'
                Priority = 1
                Reason   = 'Critical event requires immediate review.'
                RuleName = '<Default Classification>'
            }
        }


        2 {
            return [PSCustomObject]@{
                Status   = 'Needs Review'
                Priority = 2
                Reason   = 'Error event requires investigation.'
                RuleName = '<Default Classification>'
            }
        }


        3 {
            return [PSCustomObject]@{
                Status   = 'Needs Review'
                Priority = 3
                Reason   = 'Warning event should be reviewed.'
                RuleName = '<Default Classification>'
            }
        }


        default {
            return [PSCustomObject]@{
                Status   = 'Unclassified'
                Priority = 5
                Reason   = 'No classification available.'
                RuleName = '<Default Classification>'
            }
        }
    }
}

# HTML
function ConvertTo-HtmlSafeText {
    [CmdletBinding()]
    param(
        [Parameter()]
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value) {
        return ''
    }

    return [System.Net.WebUtility]::HtmlEncode(
        [string]$Value
    )
}


function Get-ImageDataUri {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Warning "Branding-Bild nicht gefunden: $Path"
        return ''
    }

    try {
        $extension = [System.IO.Path]::GetExtension(
            $Path
        ).ToLowerInvariant()

        $mimeType = switch ($extension) {
            '.png'  { 'image/png' }
            '.jpg'  { 'image/jpeg' }
            '.jpeg' { 'image/jpeg' }
            '.webp' { 'image/webp' }
            default { 'application/octet-stream' }
        }

        $bytes = [System.IO.File]::ReadAllBytes(
            $Path
        )

        $base64 = [System.Convert]::ToBase64String(
            $bytes
        )

        return "data:$mimeType;base64,$base64"
    }
    catch {
        Write-Warning (
            "Branding-Bild konnte nicht eingebettet werden: " +
            $_.Exception.Message
        )

        return ''
    }
}


function Get-StatusCssClass {
    [CmdletBinding()]
    param(
        [Parameter()]
        [AllowNull()]
        [string]$Status
    )

    switch ($Status) {
        'High Priority' {
            return 'status-critical'
        }

        'Needs Review' {
            return 'status-review'
        }

        'Known Pattern' {
            return 'status-known'
        }

        'Unclassified' {
            return 'status-neutral'
        }

        default {
            return 'status-neutral'
        }
    }
}


function Get-NoveltyCssClass {
    [CmdletBinding()]
    param(
        [Parameter()]
        [AllowNull()]
        [string]$Novelty
    )

    switch ($Novelty) {
        'New' {
            return 'novelty-new'
        }

        'Known' {
            return 'novelty-known'
        }

        'Baseline Seed' {
            return 'novelty-seed'
        }

        default {
            return 'novelty-neutral'
        }
    }
}


function New-EventLensHtmlReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Summary,

        [Parameter(Mandatory = $true)]
        [object[]]$Events,

        [Parameter(Mandatory = $true)]
        [object[]]$BaseGroups,

        [Parameter(Mandatory = $true)]
        [datetime]$ScanTime,

        [Parameter(Mandatory = $true)]
        [datetime]$StartTime,

        [Parameter(Mandatory = $true)]
        [string[]]$LogName,

        [Parameter(Mandatory = $true)]
        [string]$OutputPath,

        [Parameter()]
        [string]$BrandingImagePath = ''
    )


    $brandingDataUri = ''

    if (
        -not [string]::IsNullOrWhiteSpace(
            $BrandingImagePath
        )
    ) {
        $brandingDataUri = Get-ImageDataUri `
            -Path $BrandingImagePath
    }


    $rawEventCount = @($Events).Count
    $baseIssueCount = @($BaseGroups).Count
    $patternCount = @($Summary).Count


    $criticalCount = @(
        $Events |
            Where-Object {
                $_.Level -eq 1
            }
    ).Count


    $errorCount = @(
        $Events |
            Where-Object {
                $_.Level -eq 2
            }
    ).Count


    $warningCount = @(
        $Events |
            Where-Object {
                $_.Level -eq 3
            }
    ).Count


    $highPriorityCount = @(
        $Summary |
            Where-Object {
                $_.Status -eq 'High Priority'
            }
    ).Count


    $needsReviewCount = @(
        $Summary |
            Where-Object {
                $_.Status -eq 'Needs Review'
            }
    ).Count


    $knownPatternCount = @(
        $Summary |
            Where-Object {
                $_.Status -eq 'Known Pattern'
            }
    ).Count


    $newPatternCount = @(
        $Summary |
            Where-Object {
                $_.Novelty -eq 'New'
            }
    ).Count


    $knownBaselineCount = @(
        $Summary |
            Where-Object {
                $_.Novelty -eq 'Known'
            }
    ).Count


    $baselineSeedCount = @(
        $Summary |
            Where-Object {
                $_.Novelty -eq 'Baseline Seed'
            }
    ).Count


    $patternRows = foreach ($item in $Summary) {

        $statusClass = Get-StatusCssClass `
            -Status ([string]$item.Status)

        $noveltyClass = Get-NoveltyCssClass `
            -Novelty ([string]$item.Novelty)


        $safeProvider = ConvertTo-HtmlSafeText `
            -Value $item.Provider

        $safeStatus = ConvertTo-HtmlSafeText `
            -Value $item.Status

        $safeNovelty = ConvertTo-HtmlSafeText `
            -Value $item.Novelty

        $safePatternId = ConvertTo-HtmlSafeText `
            -Value $item.PatternId

        $safeRuleName = ConvertTo-HtmlSafeText `
            -Value $item.RuleName

        $safeReason = ConvertTo-HtmlSafeText `
            -Value $item.TriageReason

        $safeMessage = ConvertTo-HtmlSafeText `
            -Value $item.SampleMessage


        @"
<tr>
    <td>
        <span class="priority-badge priority-$($item.Priority)">
            P$($item.Priority)
        </span>
    </td>

    <td>
        <span class="status-badge $statusClass">
            $safeStatus
        </span>
    </td>

    <td>
        <span class="novelty-badge $noveltyClass">
            $safeNovelty
        </span>
    </td>

    <td>$($item.Count)</td>

    <td>
        <strong>$safeProvider</strong>
    </td>

    <td>$($item.EventId)</td>

    <td>
        <code>$safePatternId</code>
    </td>

    <td>
        $(
            ConvertTo-HtmlSafeText `
                -Value (
                    ([datetime]$item.LastSeen).ToString(
                        'dd.MM.yyyy HH:mm:ss'
                    )
                )
        )
    </td>
</tr>

<tr class="detail-row">
    <td colspan="8">
        <details>
            <summary>
                Details zu Pattern $safePatternId anzeigen
            </summary>

            <div class="detail-grid">

                <div class="detail-block">
                    <span class="detail-label">Regel</span>
                    <span>$safeRuleName</span>
                </div>

                <div class="detail-block">
                    <span class="detail-label">Triage-Grund</span>
                    <span>$safeReason</span>
                </div>

                <div class="detail-block full-width">
                    <span class="detail-label">Beispielmeldung</span>
                    <pre>$safeMessage</pre>
                </div>

            </div>
        </details>
    </td>
</tr>
"@
    }


    $patternRowsHtml = $patternRows -join [Environment]::NewLine


    $heroStyle = if (
        -not [string]::IsNullOrWhiteSpace(
            $brandingDataUri
        )
    ) {
        "background-image: linear-gradient(90deg, rgba(4,18,18,.30), rgba(2,10,10,.72)), url('$brandingDataUri');"
    }
    else {
        ''
    }


    $html = @"
<!DOCTYPE html>
<html lang="de">

<head>
    <meta charset="utf-8">
    <meta
        name="viewport"
        content="width=device-width, initial-scale=1"
    >

    <title>Nolden EventLens Report</title>

    <style>

        :root {
            --bg: #07100f;
            --surface: #0d1917;
            --surface-2: #11211e;
            --border: rgba(105, 255, 176, 0.16);

            --text: #edf8f4;
            --muted: #91aaa2;

            --teal: #27d7c4;
            --green: #76ff7a;
            --green-2: #45e26a;

            --critical: #ff5f68;
            --review: #ffb84d;
            --known: #62e887;
            --neutral: #96a9a4;

            --shadow:
                0 18px 50px rgba(0, 0, 0, 0.28);
        }


        * {
            box-sizing: border-box;
        }


        body {
            margin: 0;
            background:
                radial-gradient(
                    circle at 15% 0%,
                    rgba(39, 215, 196, 0.10),
                    transparent 30%
                ),
                radial-gradient(
                    circle at 70% 10%,
                    rgba(118, 255, 122, 0.08),
                    transparent 28%
                ),
                var(--bg);

            color: var(--text);

            font-family:
                Inter,
                Segoe UI,
                Arial,
                sans-serif;
        }


        .container {
            width: min(1500px, calc(100% - 40px));
            margin: 0 auto;
            padding-bottom: 60px;
        }


        .hero {
            aspect-ratio: 4 / 1;
            min-height: 0;
            margin-top: 24px;

            border:
                1px solid var(--border);

            border-radius: 24px;

            background:
                linear-gradient(
                    90deg,
                    #1a8f91,
                    #49bd6e,
                    #06100f
                );

            $heroStyle

            background-size: cover;
            background-repeat: no-repeat;
            background-position: center center;

            box-shadow: var(--shadow);

            display: flex;
            align-items: stretch;

            overflow: hidden;
        }


        .hero-content {
            width: min(43%, 660px);
            height: 100%;

            padding:
                clamp(22px, 2.8vw, 42px);

            display: flex;
            flex-direction: column;
            justify-content: center;

            background:
                linear-gradient(
                    90deg,
                    rgba(3, 10, 9, 0.90) 0%,
                    rgba(3, 10, 9, 0.70) 58%,
                    rgba(3, 10, 9, 0.18) 88%,
                    rgba(3, 10, 9, 0.00) 100%
                );
        }


        .eyebrow {
            color: var(--green);

            font-size: 13px;
            font-weight: 800;

            letter-spacing: 0.18em;

            text-transform: uppercase;
        }


        h1 {
            margin:
                10px 0 8px;

            font-size:
                clamp(34px, 5vw, 68px);

            line-height: 1;

            letter-spacing: -0.04em;
        }


        .motto {
            color: var(--teal);

            font-size:
                clamp(16px, 2vw, 23px);

            font-weight: 700;
        }


        .meta {
            margin-top: 22px;

            display: flex;
            flex-wrap: wrap;
            gap: 10px;
        }


        .meta-pill {
            padding:
                8px 12px;

            border:
                1px solid var(--border);

            border-radius: 999px;

            background:
                rgba(5, 15, 14, 0.62);

            color:
                #d8ebe5;

            font-size:
                13px;

            backdrop-filter:
                blur(6px);
        }


        .section {
            margin-top: 28px;
        }


        .section-header {
            margin-bottom: 14px;

            display: flex;
            align-items: end;
            justify-content: space-between;
            gap: 16px;
        }


        .section-title {
            margin: 0;

            font-size: 23px;

            letter-spacing: -0.02em;
        }


        .section-subtitle {
            color: var(--muted);
            font-size: 13px;
        }


        .kpi-grid {
            display: grid;

            grid-template-columns:
                repeat(
                    4,
                    minmax(0, 1fr)
                );

            gap: 16px;
        }


        .kpi-card {
            min-height: 132px;

            padding: 22px;

            border:
                1px solid var(--border);

            border-radius: 18px;

            background:
                linear-gradient(
                    145deg,
                    rgba(17, 33, 30, 0.98),
                    rgba(10, 22, 20, 0.98)
                );

            box-shadow:
                0 12px 30px rgba(0,0,0,.16);
        }


        .kpi-label {
            color: var(--muted);

            font-size: 12px;
            font-weight: 800;

            letter-spacing: 0.10em;

            text-transform: uppercase;
        }


        .kpi-value {
            margin-top: 12px;

            font-size: 42px;
            font-weight: 800;

            letter-spacing: -0.04em;
        }


        .kpi-accent {
            color: var(--green);
        }


        .triage-grid {
            display: grid;

            grid-template-columns:
                repeat(
                    4,
                    minmax(0, 1fr)
                );

            gap: 16px;
        }


        .triage-card {
            padding: 18px 20px;

            border:
                1px solid var(--border);

            border-radius: 16px;

            background:
                var(--surface);
        }


        .triage-card .number {
            margin-top: 8px;

            font-size: 30px;
            font-weight: 800;
        }


        .table-wrapper {
            overflow-x: auto;

            border:
                1px solid var(--border);

            border-radius: 18px;

            background:
                rgba(9, 20, 18, 0.95);

            box-shadow:
                var(--shadow);
        }


        table {
            width: 100%;

            border-collapse: collapse;

            min-width: 1080px;
        }


        th {
            padding:
                15px 16px;

            background:
                #10221e;

            color:
                #b8cec7;

            font-size:
                11px;

            letter-spacing:
                0.08em;

            text-align:
                left;

            text-transform:
                uppercase;
        }


        td {
            padding:
                14px 16px;

            border-top:
                1px solid
                rgba(
                    255,
                    255,
                    255,
                    0.045
                );

            vertical-align:
                middle;
        }


        tr:hover > td {
            background:
                rgba(
                    118,
                    255,
                    122,
                    0.025
                );
        }


        code {
            color: var(--teal);

            font-family:
                Consolas,
                'Cascadia Code',
                monospace;

            font-size: 12px;
        }


        .status-badge,
        .novelty-badge,
        .priority-badge {
            display: inline-flex;

            align-items: center;

            min-height: 28px;

            padding:
                5px 9px;

            border-radius:
                999px;

            font-size:
                11px;

            font-weight:
                800;

            white-space:
                nowrap;
        }


        .status-critical {
            color:
                #ffd9dc;

            background:
                rgba(
                    255,
                    95,
                    104,
                    0.14
                );

            border:
                1px solid
                rgba(
                    255,
                    95,
                    104,
                    0.28
                );
        }


        .status-review {
            color:
                #ffe3b8;

            background:
                rgba(
                    255,
                    184,
                    77,
                    0.13
                );

            border:
                1px solid
                rgba(
                    255,
                    184,
                    77,
                    0.28
                );
        }


        .status-known {
            color:
                #c9ffd7;

            background:
                rgba(
                    98,
                    232,
                    135,
                    0.13
                );

            border:
                1px solid
                rgba(
                    98,
                    232,
                    135,
                    0.27
                );
        }


        .status-neutral {
            color:
                #d5dfdc;

            background:
                rgba(
                    150,
                    169,
                    164,
                    0.12
                );

            border:
                1px solid
                rgba(
                    150,
                    169,
                    164,
                    0.25
                );
        }


        .novelty-new {
            color:
                #081310;

            background:
                var(--green);
        }


        .novelty-known {
            color:
                #bff8ed;

            background:
                rgba(
                    39,
                    215,
                    196,
                    0.14
                );

            border:
                1px solid
                rgba(
                    39,
                    215,
                    196,
                    0.28
                );
        }


        .novelty-seed {
            color:
                #d7e3ff;

            background:
                rgba(
                    119,
                    148,
                    255,
                    0.15
                );

            border:
                1px solid
                rgba(
                    119,
                    148,
                    255,
                    0.28
                );
        }


        .novelty-neutral {
            color:
                var(--muted);

            background:
                rgba(
                    255,
                    255,
                    255,
                    0.05
                );
        }


        .priority-badge {
            color:
                #07100f;

            background:
                var(--green);
        }


        .priority-1 {
            background:
                var(--critical);

            color:
                #fff;
        }


        .priority-2 {
            background:
                #ff8f5b;

            color:
                #1b0d08;
        }


        .priority-3 {
            background:
                var(--review);

            color:
                #1a1003;
        }


        .priority-4 {
            background:
                var(--known);

            color:
                #05120a;
        }


        .priority-5 {
            background:
                var(--neutral);

            color:
                #07100f;
        }


        .detail-row td {
            padding:
                0 16px 14px;
        }


        details {
            padding:
                12px 14px;

            border-radius:
                12px;

            background:
                rgba(
                    255,
                    255,
                    255,
                    0.025
                );
        }


        summary {
            cursor:
                pointer;

            color:
                var(--teal);

            font-size:
                13px;

            font-weight:
                700;
        }


        .detail-grid {
            margin-top:
                14px;

            display:
                grid;

            grid-template-columns:
                repeat(
                    2,
                    minmax(0, 1fr)
                );

            gap:
                14px;
        }


        .detail-block {
            padding:
                14px;

            border:
                1px solid
                rgba(
                    255,
                    255,
                    255,
                    0.05
                );

            border-radius:
                10px;

            background:
                rgba(
                    0,
                    0,
                    0,
                    0.15
                );
        }


        .detail-label {
            display:
                block;

            margin-bottom:
                7px;

            color:
                var(--muted);

            font-size:
                11px;

            font-weight:
                800;

            letter-spacing:
                0.08em;

            text-transform:
                uppercase;
        }


        .full-width {
            grid-column:
                1 / -1;
        }


        pre {
            margin:
                8px 0 0;

            padding:
                14px;

            overflow-x:
                auto;

            border-radius:
                10px;

            background:
                #050c0b;

            color:
                #cce6de;

            font-family:
                Consolas,
                'Cascadia Code',
                monospace;

            font-size:
                12px;

            white-space:
                pre-wrap;
        }


        footer {
            margin-top:
                30px;

            padding:
                22px 0;

            color:
                var(--muted);

            text-align:
                center;

            font-size:
                12px;
        }


        .footer-brand {
            color:
                var(--green);

            font-weight:
                800;
        }


        @media (
            max-width: 1000px
        ) {
            .kpi-grid,
            .triage-grid {
                grid-template-columns:
                    repeat(
                        2,
                        minmax(0, 1fr)
                    );
            }
        }


        @media (
            max-width: 620px
        ) {
            .container {
                width:
                    min(
                        100% - 20px,
                        1500px
                    );
            }

            .hero {
                aspect-ratio: auto;
                min-height: 320px;
                background-position: center center;
            }

            .hero-content {
                width: 100%;
                padding: 30px 22px;

                background:
                    linear-gradient(
                        90deg,
                        rgba(3, 10, 9, 0.88),
                        rgba(3, 10, 9, 0.52),
                        rgba(3, 10, 9, 0.20)
                    );
            }

            .kpi-grid,
            .triage-grid {
                grid-template-columns:
                    1fr;
            }

            .detail-grid {
                grid-template-columns:
                    1fr;
            }
        }

    </style>
</head>


<body>

<div class="container">


    <header
        class="hero"
    >

        <div class="hero-content">

            <div class="eyebrow">
                Windows Event Log Triage
            </div>

            <h1>
                Nolden EventLens
            </h1>

            <div class="motto">
                bauen. testen. verstehen. verbessern.
            </div>


            <div class="meta">

                <span class="meta-pill">
                    Rechner:
                    $(
                        ConvertTo-HtmlSafeText `
                            -Value $env:COMPUTERNAME
                    )
                </span>

                <span class="meta-pill">
                    Zeitraum:
                    $(
                        $StartTime.ToString(
                            'dd.MM.yyyy HH:mm'
                        )
                    )
                    &ndash;
                    $(
                        $ScanTime.ToString(
                            'dd.MM.yyyy HH:mm'
                        )
                    )
                </span>

                <span class="meta-pill">
                    Logs:
                    $(
                        ConvertTo-HtmlSafeText `
                            -Value (
                                $LogName -join ', '
                            )
                    )
                </span>

            </div>

        </div>

    </header>


    <section class="section">

        <div class="section-header">

            <div>
                <h2 class="section-title">
                    System&uuml;bersicht
                </h2>

                <div class="section-subtitle">
                    Verdichtung der analysierten Eventlogs
                </div>
            </div>

        </div>


        <div class="kpi-grid">

            <div class="kpi-card">
                <div class="kpi-label">
                    Raw Events
                </div>

                <div class="kpi-value">
                    $rawEventCount
                </div>
            </div>


            <div class="kpi-card">
                <div class="kpi-label">
                    Base Issues
                </div>

                <div class="kpi-value">
                    $baseIssueCount
                </div>
            </div>


            <div class="kpi-card">
                <div class="kpi-label">
                    Message Patterns
                </div>

                <div class="kpi-value">
                    $patternCount
                </div>
            </div>


            <div class="kpi-card">
                <div class="kpi-label">
                    New Patterns
                </div>

                <div class="kpi-value kpi-accent">
                    $newPatternCount
                </div>
            </div>

        </div>

    </section>


    <section class="section">

        <div class="section-header">

            <div>
                <h2 class="section-title">
                    Triage
                </h2>

                <div class="section-subtitle">
                    Priorisierte Pattern-Klassifizierung
                </div>
            </div>

        </div>


        <div class="triage-grid">

            <div class="triage-card">
                <div class="kpi-label">
                    High Priority
                </div>

                <div
                    class="number"
                    style="color: var(--critical)"
                >
                    $highPriorityCount
                </div>
            </div>


            <div class="triage-card">
                <div class="kpi-label">
                    Needs Review
                </div>

                <div
                    class="number"
                    style="color: var(--review)"
                >
                    $needsReviewCount
                </div>
            </div>


            <div class="triage-card">
                <div class="kpi-label">
                    Known Pattern
                </div>

                <div
                    class="number"
                    style="color: var(--known)"
                >
                    $knownPatternCount
                </div>
            </div>


            <div class="triage-card">
                <div class="kpi-label">
                    Known Baseline
                </div>

                <div
                    class="number"
                    style="color: var(--teal)"
                >
                    $knownBaselineCount
                </div>
            </div>

        </div>

    </section>


    <section class="section">

        <div class="section-header">

            <div>
                <h2 class="section-title">
                    Event Severity
                </h2>

                <div class="section-subtitle">
                    Rohdaten vor Pattern-Verdichtung
                </div>
            </div>

        </div>


        <div class="triage-grid">

            <div class="triage-card">
                <div class="kpi-label">
                    Critical
                </div>

                <div class="number">
                    $criticalCount
                </div>
            </div>


            <div class="triage-card">
                <div class="kpi-label">
                    Errors
                </div>

                <div class="number">
                    $errorCount
                </div>
            </div>


            <div class="triage-card">
                <div class="kpi-label">
                    Warnings
                </div>

                <div class="number">
                    $warningCount
                </div>
            </div>


            <div class="triage-card">
                <div class="kpi-label">
                    Baseline Seed
                </div>

                <div class="number">
                    $baselineSeedCount
                </div>
            </div>

        </div>

    </section>


    <section class="section">

        <div class="section-header">

            <div>
                <h2 class="section-title">
                    Erkannte Patterns
                </h2>

                <div class="section-subtitle">
                    Provider, Event ID, Fingerprint und Triage-Status
                </div>
            </div>

        </div>


        <div class="table-wrapper">

            <table>

                <thead>
                    <tr>
                        <th>Priority</th>
                        <th>Status</th>
                        <th>Novelty</th>
                        <th>Count</th>
                        <th>Provider</th>
                        <th>Event ID</th>
                        <th>Pattern ID</th>
                        <th>Last Seen</th>
                    </tr>
                </thead>

                <tbody>
                    $patternRowsHtml
                </tbody>

            </table>

        </div>

    </section>


    <footer>

        <span class="footer-brand">
            NOLDEN.TECH
        </span>

        · EventLens

        · bauen. testen. verstehen. verbessern.

    </footer>


</div>

</body>

</html>
"@


    $utf8WithBom = New-Object `
        System.Text.UTF8Encoding($true)

    [System.IO.File]::WriteAllText(
        $OutputPath,
        $html,
        $utf8WithBom
    )
}

# Regeln und Reports vorbereiten
$rules = @()

if (Test-Path -LiteralPath $RulesPath) {

    try {
        Write-Verbose "Lade Regeldatei: $RulesPath"

        $ruleConfig = Get-Content `
            -LiteralPath $RulesPath `
            -Raw `
            -Encoding UTF8 |
            ConvertFrom-Json


        $rulesProperty = $ruleConfig.PSObject.Properties['rules']


        if ($null -ne $rulesProperty) {

            $rules = @(
                $rulesProperty.Value
            )
        }
        elseif ($ruleConfig -is [System.Array]) {

            $rules = @(
                $ruleConfig
            )
        }
        else {
            Write-Warning (
                'Die Regeldatei enthält keine gültige rules-Struktur.'
            )

            $rules = @()
        }
    }
    catch {
        Write-Warning 'Regeldatei konnte nicht geladen werden.'
        Write-Warning $_.Exception.Message
        Write-Warning (
            'EventLens läuft ohne benutzerdefinierte Regeln weiter.'
        )

        $rules = @()
    }
}
else {
    Write-Warning "Keine Regeldatei gefunden: $RulesPath"
    Write-Warning (
        'EventLens verwendet nur die Standardklassifizierung.'
    )
}


$activeRuleCount = @(
    $rules |
        Where-Object {

            $enabled = Get-RulePropertyValue `
                -Rule $_ `
                -PropertyName 'enabled' `
                -DefaultValue $true

            try {
                [System.Convert]::ToBoolean(
                    $enabled
                )
            }
            catch {
                $true
            }
        }
).Count


$scanTime = Get-Date
$startTime = $scanTime.AddHours(-$Hours)


if (-not (Test-Path -LiteralPath $OutputPath)) {

    $newDirectoryParams = @{
        ItemType = 'Directory'
        Path     = $OutputPath
        Force    = $true
    }

    New-Item @newDirectoryParams | Out-Null
}


$timestamp = Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'

$csvPath = Join-Path `
    -Path $OutputPath `
    -ChildPath "EventLens_$timestamp.csv"

$htmlPath = Join-Path `
    -Path $OutputPath `
    -ChildPath "EventLens_$timestamp.html"

# Analyse
Write-Host ''
Write-Host '============================================================'
Write-Host ' NOLDEN EVENTLENS'
Write-Host ' Windows Event Log Triage'
Write-Host '============================================================'
Write-Host ''

Write-Host 'Version  : 0.5.1'
Write-Host "Zeitraum : $startTime bis $scanTime"
Write-Host "Logs     : $($LogName -join ', ')"
Write-Host 'Level    : Critical, Error, Warning'
Write-Host "Regeln   : $($rules.Count) geladen / $activeRuleCount aktiv"
Write-Host ''


$filter = @{
    LogName   = $LogName
    StartTime = $startTime
    Level     = @(1, 2, 3)
}


try {
    Write-Host 'Lese Ereignisprotokolle...'

    $getWinEventParams = @{
        FilterHashtable = $filter
        ErrorAction     = 'Stop'
    }

    $events = @(
        Get-WinEvent @getWinEventParams
    )
}
catch {

    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
        $events = @()
    }
    else {
        Write-Error @"
EventLens konnte die Ereignisprotokolle nicht lesen.

Fehler:
$($_.Exception.Message)

Mögliche Ursachen:
- Fehlende Berechtigung
- Ungültiger Logname
- Event Log Service nicht verfügbar
- Zugriff auf ein Protokoll verweigert
"@

        exit 1
    }
}


if ($events.Count -eq 0) {

    Write-Host ''
    Write-Host 'Keine passenden Ereignisse gefunden.'
    Write-Host ''
    Write-Host 'EventLens Analyse abgeschlossen.'
    Write-Host ''

    exit 0
}


Write-Host "Gefundene Events: $($events.Count)"
Write-Host 'Gruppiere wiederkehrende Probleme...'


$baseGroups = @(
    $events |
        Group-Object -Property `
            LogName,
            ProviderName,
            Id,
            Level
)


Write-Host 'Erzeuge Message Fingerprints...'
Write-Host ''

$fingerprintedEvents = @(
    foreach ($event in $events) {


        $eventMessage = if (
            [string]::IsNullOrWhiteSpace($event.Message)
        ) {
            ''
        }
        else {
            [string]$event.Message
        }


        $normalizedMessage = Get-NormalizedEventMessage `
            -Message $eventMessage


        $patternId = Get-StringFingerprint `
            -Text $normalizedMessage `
            -Length 12


        [PSCustomObject]@{
            OriginalEvent     = $event

            LogName           = [string]$event.LogName
            ProviderName      = [string]$event.ProviderName
            EventId           = [int]$event.Id
            Level             = [int]$event.Level
            TimeCreated       = $event.TimeCreated

            OriginalMessage   = $eventMessage
            NormalizedMessage = $normalizedMessage

            PatternId         = $patternId
        }
    }
)


$groups = @(
    $fingerprintedEvents |
        Group-Object -Property `
            LogName,
            ProviderName,
            EventId,
            Level,
            PatternId
)


$summary = @(
    foreach ($group in $groups) {


        $groupEvents = @(
            $group.Group |
                Sort-Object -Property TimeCreated
        )


        $firstEvent = $groupEvents[0]
        $lastEvent = $groupEvents[-1]


        $messageEvent = $groupEvents |
            Where-Object {
                -not [string]::IsNullOrWhiteSpace(
                    $_.OriginalMessage
                )
            } |
            Select-Object -First 1


        $fullMessage = if ($null -ne $messageEvent) {
            [string]$messageEvent.OriginalMessage
        }
        else {
            ''
        }


        $sampleMessage = if (
            -not [string]::IsNullOrWhiteSpace($fullMessage)
        ) {
            Get-ShortMessage `
                -Message $fullMessage `
                -MaxLength 300
        }
        else {
            '<Keine Meldung verfügbar>'
        }


        $classificationParams = @{
            Provider  = [string]$firstEvent.ProviderName
            EventId   = [int]$firstEvent.EventId
            PatternId = [string]$firstEvent.PatternId
            Level     = [int]$firstEvent.Level
            Message   = $fullMessage
            Rules     = $rules
        }

        $classification = Get-TriageClassification `
            @classificationParams


        [PSCustomObject]@{
            Priority          = [int]$classification.Priority
            Status            = [string]$classification.Status

            Severity          = Get-EventSeverityName `
                                    -Level ([int]$firstEvent.Level)

            Level             = [int]$firstEvent.Level
            Count             = [int]$group.Count

            LogName           = [string]$firstEvent.LogName
            Provider          = [string]$firstEvent.ProviderName
            EventId           = [int]$firstEvent.EventId

            PatternId         = [string]$firstEvent.PatternId

            FirstSeen         = $firstEvent.TimeCreated
            LastSeen          = $lastEvent.TimeCreated

            RuleName          = [string]$classification.RuleName
            TriageReason      = [string]$classification.Reason

            SampleMessage     = $sampleMessage
            NormalizedMessage = [string]$firstEvent.NormalizedMessage
        }
    }
)


$sortedSummary = @(
    $summary |
        Sort-Object `
            @{
                Expression = 'Priority'
                Ascending  = $true
            },
            @{
                Expression = 'Count'
                Descending = $true
            },
            @{
                Expression = 'LastSeen'
                Descending = $true
            }
)


$baselineState = Read-JsonFile `
    -Path $BaselinePath


if ($null -eq $baselineState) {

    $baselineState = [PSCustomObject]@{
        schemaVersion = 1
        computerName  = $env:COMPUTERNAME
        createdAt     = $scanTime.ToString('o')
        updatedAt     = $scanTime.ToString('o')
        patterns      = @()
    }
}


if (
    $null -eq $baselineState.PSObject.Properties['schemaVersion']
) {
    Set-ObjectPropertyValue `
        -InputObject $baselineState `
        -PropertyName 'schemaVersion' `
        -Value 1
}

if (
    $null -eq $baselineState.PSObject.Properties['computerName']
) {
    Set-ObjectPropertyValue `
        -InputObject $baselineState `
        -PropertyName 'computerName' `
        -Value $env:COMPUTERNAME
}

if (
    $null -eq $baselineState.PSObject.Properties['createdAt']
) {
    Set-ObjectPropertyValue `
        -InputObject $baselineState `
        -PropertyName 'createdAt' `
        -Value $scanTime.ToString('o')
}

if (
    $null -eq $baselineState.PSObject.Properties['patterns']
) {
    Set-ObjectPropertyValue `
        -InputObject $baselineState `
        -PropertyName 'patterns' `
        -Value @()
}


$baselinePatterns = @(
    Get-ObjectPropertyValue `
        -InputObject $baselineState `
        -PropertyName 'patterns' `
        -DefaultValue @()
)


$baselineSeedMode = (
    $baselinePatterns.Count -eq 0
)


$baselineIndex = @{}


foreach ($baselinePattern in $baselinePatterns) {

    if ($null -eq $baselinePattern) {
        continue
    }

    $existingKey = [string](
        Get-ObjectPropertyValue `
            -InputObject $baselinePattern `
            -PropertyName 'key' `
            -DefaultValue ''
    )

    if (
        -not [string]::IsNullOrWhiteSpace($existingKey)
    ) {
        $baselineIndex[$existingKey] = $baselinePattern
    }
}


$stateAwareSummary = @(
    foreach ($item in $sortedSummary) {

        $patternKey = Get-PatternKey `
            -LogName ([string]$item.LogName) `
            -Provider ([string]$item.Provider) `
            -EventId ([int]$item.EventId) `
            -Level ([int]$item.Level) `
            -PatternId ([string]$item.PatternId)


        if ($baselineSeedMode) {

            $novelty = 'Baseline Seed'
        }
        elseif ($baselineIndex.ContainsKey($patternKey)) {

            $novelty = 'Known'
        }
        else {

            $novelty = 'New'
        }


        $item |
            Add-Member `
                -MemberType NoteProperty `
                -Name PatternKey `
                -Value $patternKey `
                -Force

        $item |
            Add-Member `
                -MemberType NoteProperty `
                -Name Novelty `
                -Value $novelty `
                -Force


        $item
    }
)


$observationTime = Get-Date


foreach ($item in $sortedSummary) {

    $patternKey = [string]$item.PatternKey


    if ($baselineIndex.ContainsKey($patternKey)) {

        $baselineEntry = $baselineIndex[$patternKey]


        $seenInRuns = [int](
            Get-ObjectPropertyValue `
                -InputObject $baselineEntry `
                -PropertyName 'seenInRuns' `
                -DefaultValue 0
        )


        Set-ObjectPropertyValue `
            -InputObject $baselineEntry `
            -PropertyName 'lastObservedAt' `
            -Value $observationTime.ToString('o')

        Set-ObjectPropertyValue `
            -InputObject $baselineEntry `
            -PropertyName 'lastEventSeen' `
            -Value ([datetime]$item.LastSeen).ToString('o')

        Set-ObjectPropertyValue `
            -InputObject $baselineEntry `
            -PropertyName 'lastRunCount' `
            -Value ([int]$item.Count)

        Set-ObjectPropertyValue `
            -InputObject $baselineEntry `
            -PropertyName 'seenInRuns' `
            -Value ($seenInRuns + 1)

        Set-ObjectPropertyValue `
            -InputObject $baselineEntry `
            -PropertyName 'lastStatus' `
            -Value ([string]$item.Status)

        Set-ObjectPropertyValue `
            -InputObject $baselineEntry `
            -PropertyName 'lastPriority' `
            -Value ([int]$item.Priority)
    }


    else {

        $newBaselineEntry = [PSCustomObject]@{
            key             = $patternKey
            logName         = [string]$item.LogName
            provider        = [string]$item.Provider
            eventId         = [int]$item.EventId
            level           = [int]$item.Level
            severity        = [string]$item.Severity
            patternId       = [string]$item.PatternId

            firstObservedAt = $observationTime.ToString('o')
            lastObservedAt  = $observationTime.ToString('o')

            firstEventSeen  = (
                [datetime]$item.FirstSeen
            ).ToString('o')

            lastEventSeen   = (
                [datetime]$item.LastSeen
            ).ToString('o')

            seenInRuns      = 1
            lastRunCount    = [int]$item.Count

            lastStatus      = [string]$item.Status
            lastPriority    = [int]$item.Priority
        }


        $baselinePatterns += $newBaselineEntry

        $baselineIndex[$patternKey] = $newBaselineEntry
    }
}


Set-ObjectPropertyValue `
    -InputObject $baselineState `
    -PropertyName 'updatedAt' `
    -Value $observationTime.ToString('o')

Set-ObjectPropertyValue `
    -InputObject $baselineState `
    -PropertyName 'patterns' `
    -Value @($baselinePatterns)

$sortedSummary = $stateAwareSummary


$criticalEventCount = @(
    $events |
        Where-Object {
            $_.Level -eq 1
        }
).Count


$errorEventCount = @(
    $events |
        Where-Object {
            $_.Level -eq 2
        }
).Count


$warningEventCount = @(
    $events |
        Where-Object {
            $_.Level -eq 3
        }
).Count


$highPriorityIssueCount = @(
    $sortedSummary |
        Where-Object {
            $_.Status -eq 'High Priority'
        }
).Count


$needsReviewIssueCount = @(
    $sortedSummary |
        Where-Object {
            $_.Status -eq 'Needs Review'
        }
).Count


$knownPatternIssueCount = @(
    $sortedSummary |
        Where-Object {
            $_.Status -eq 'Known Pattern'
        }
).Count


$unclassifiedIssueCount = @(
    $sortedSummary |
        Where-Object {
            $_.Status -eq 'Unclassified'
        }
).Count


$newPatternCount = @(
    $sortedSummary |
        Where-Object {
            $_.Novelty -eq 'New'
        }
).Count


$knownBaselinePatternCount = @(
    $sortedSummary |
        Where-Object {
            $_.Novelty -eq 'Known'
        }
).Count


$baselineSeedPatternCount = @(
    $sortedSummary |
        Where-Object {
            $_.Novelty -eq 'Baseline Seed'
        }
).Count


$historyState = Read-JsonFile `
    -Path $HistoryPath


if ($null -eq $historyState) {

    $historyState = [PSCustomObject]@{
        schemaVersion = 1
        computerName  = $env:COMPUTERNAME
        createdAt     = $scanTime.ToString('o')
        updatedAt     = $scanTime.ToString('o')
        runs          = @()
    }
}


if (
    $null -eq $historyState.PSObject.Properties['runs']
) {
    Set-ObjectPropertyValue `
        -InputObject $historyState `
        -PropertyName 'runs' `
        -Value @()
}


$historyRuns = @(
    Get-ObjectPropertyValue `
        -InputObject $historyState `
        -PropertyName 'runs' `
        -DefaultValue @()
)


$historyPatterns = @(
    foreach ($item in $sortedSummary) {

        [PSCustomObject]@{
            patternKey   = [string]$item.PatternKey
            patternId    = [string]$item.PatternId

            novelty      = [string]$item.Novelty
            status       = [string]$item.Status
            priority     = [int]$item.Priority
            severity     = [string]$item.Severity

            logName      = [string]$item.LogName
            provider     = [string]$item.Provider
            eventId      = [int]$item.EventId
            level        = [int]$item.Level

            count        = [int]$item.Count

            firstSeen    = (
                [datetime]$item.FirstSeen
            ).ToString('o')

            lastSeen     = (
                [datetime]$item.LastSeen
            ).ToString('o')

            ruleName     = [string]$item.RuleName
            triageReason = [string]$item.TriageReason
        }
    }
)


$scanCompletedAt = Get-Date


$historyRun = [PSCustomObject]@{
    runId           = [guid]::NewGuid().ToString()

    scanStartedAt   = $scanTime.ToString('o')
    scanCompletedAt = $scanCompletedAt.ToString('o')

    windowHours     = [int]$Hours

    logs            = @(
        $LogName
    )

    totals          = [PSCustomObject]@{
        rawEvents        = [int]$events.Count
        baseIssueGroups  = [int]$baseGroups.Count
        uniquePatterns   = [int]$sortedSummary.Count

        criticalEvents   = [int]$criticalEventCount
        errorEvents      = [int]$errorEventCount
        warningEvents    = [int]$warningEventCount

        highPriority     = [int]$highPriorityIssueCount
        needsReview      = [int]$needsReviewIssueCount
        knownPattern     = [int]$knownPatternIssueCount
        unclassified     = [int]$unclassifiedIssueCount

        newPatterns      = [int]$newPatternCount
        knownBaseline    = [int]$knownBaselinePatternCount
        baselineSeed     = [int]$baselineSeedPatternCount
    }

    patterns        = $historyPatterns
}


$historyRuns += $historyRun


if ($historyRuns.Count -gt $HistoryRetention) {

    $historyRuns = @(
        $historyRuns |
            Select-Object -Last $HistoryRetention
    )
}


Set-ObjectPropertyValue `
    -InputObject $historyState `
    -PropertyName 'updatedAt' `
    -Value $scanCompletedAt.ToString('o')

Set-ObjectPropertyValue `
    -InputObject $historyState `
    -PropertyName 'runs' `
    -Value @($historyRuns)


try {
    Write-JsonFile `
        -Data $baselineState `
        -Path $BaselinePath `
        -Depth 12

    Write-JsonFile `
        -Data $historyState `
        -Path $HistoryPath `
        -Depth 15
}
catch {
    Write-Error (
        "State-Dateien konnten nicht gespeichert werden: " +
        $_.Exception.Message
    )

    exit 1
}


Write-Host '============================================================'
Write-Host ' TRIAGE SUMMARY'
Write-Host '============================================================'
Write-Host ''


Write-Host 'RAW EVENTS'
Write-Host '------------------------------------------------------------'

Write-Host "Critical Events   : $criticalEventCount"
Write-Host "Error Events      : $errorEventCount"
Write-Host "Warning Events    : $warningEventCount"
Write-Host ''

Write-Host "Gesamt Events     : $($events.Count)"
Write-Host ''


Write-Host 'BASE ISSUES'
Write-Host '------------------------------------------------------------'

Write-Host "Base Issue Groups : $($baseGroups.Count)"
Write-Host ''


Write-Host 'MESSAGE PATTERNS'
Write-Host '------------------------------------------------------------'

Write-Host "Unique Patterns   : $($sortedSummary.Count)"
Write-Host "High Priority     : $highPriorityIssueCount"
Write-Host "Needs Review      : $needsReviewIssueCount"
Write-Host "Known Pattern     : $knownPatternIssueCount"
Write-Host "Unclassified      : $unclassifiedIssueCount"
Write-Host ''
Write-Host ''
Write-Host 'BASELINE COMPARISON'
Write-Host '------------------------------------------------------------'

Write-Host "New Patterns      : $newPatternCount"
Write-Host "Known Baseline    : $knownBaselinePatternCount"
Write-Host "Baseline Seed     : $baselineSeedPatternCount"
Write-Host ''


Write-Host "TOP $Top ISSUES"
Write-Host '------------------------------------------------------------'
Write-Host ''

$sortedSummary |
    Select-Object -First $Top |
    Format-Table `
        Novelty,
        Priority,
        Status,
        Severity,
        Count,
        Provider,
        EventId,
        PatternId,
        LastSeen `
        -AutoSize


try {
    $exportData = $sortedSummary |
    Select-Object `
        PatternKey,
        PatternId,
        Novelty,
        Priority,
        Status,
        Severity,
        Count,
        LogName,
        Provider,
        EventId,
        FirstSeen,
        LastSeen,
        RuleName,
        TriageReason,
        SampleMessage,
        NormalizedMessage

    $exportCsvParams = @{
        Path              = $csvPath
        NoTypeInformation = $true
        Encoding          = 'UTF8'
        UseCulture        = $true
    }


    $exportData |
        Export-Csv @exportCsvParams


    Write-Host ''
    Write-Host 'Report gespeichert:'
    Write-Host $csvPath
}
catch {
    Write-Error (
        "CSV-Export fehlgeschlagen: $($_.Exception.Message)"
    )

    exit 1
}


# HTML-Report
try {
    $htmlReportParams = @{
        Summary           = $sortedSummary
        Events            = $events
        BaseGroups        = $baseGroups
        ScanTime          = $scanTime
        StartTime         = $startTime
        LogName           = $LogName
        OutputPath        = $htmlPath
        BrandingImagePath = $BrandingImagePath
    }

    New-EventLensHtmlReport @htmlReportParams

    Write-Host ''
    Write-Host 'HTML Dashboard gespeichert:'
    Write-Host $htmlPath
}
catch {
    Write-Warning 'HTML-Report konnte nicht erzeugt werden.'
    Write-Warning $_.Exception.Message
}

if ($OpenReport -and (Test-Path -LiteralPath $htmlPath)) {
    Start-Process -FilePath $htmlPath
}

Write-Host ''
Write-Host 'EventLens Analyse abgeschlossen.'
Write-Host ''
