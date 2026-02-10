# Config management for NoteFlow

function Get-NoteFlowConfigPath {
    [CmdletBinding()]
    param()
    $configDir = Join-Path $HOME '.NoteFlow'
    return (Join-Path $configDir 'config.json')
}

function Read-NoteFlowConfig {
    [CmdletBinding()]
    param()

    $configPath = Get-NoteFlowConfigPath

    if (-not (Test-Path $configPath)) {
        throw "NoteFlow is not initialized. Run Initialize-NoteFlow first."
    }

    $raw = Get-Content -Path $configPath -Raw
    $config = $raw | ConvertFrom-Json
    return $config
}

function Write-NoteFlowConfig {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSObject]$Config
    )

    $configPath = Get-NoteFlowConfigPath
    $configDir = Split-Path $configPath -Parent

    if (-not (Test-Path $configDir)) {
        New-Item -ItemType Directory -Path $configDir -Force | Out-Null
    }

    $Config | ConvertTo-Json -Depth 10 | Set-Content -Path $configPath -Encoding UTF8
}

function Resolve-SiteName {
    [CmdletBinding()]
    param(
        [string]$SiteName,
        [PSObject]$Config
    )

    if ([string]::IsNullOrWhiteSpace($SiteName)) {
        $SiteName = $Config.defaultSite
    }

    if ([string]::IsNullOrWhiteSpace($SiteName)) {
        throw "No site specified and no default site configured."
    }

    $site = $Config.sites | Where-Object { $_.name -eq $SiteName }
    if (-not $site) {
        throw "Site '$SiteName' not found. Available sites: $($Config.sites.name -join ', ')"
    }

    return $site
}
