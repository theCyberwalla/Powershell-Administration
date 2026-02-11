function Initialize-NoteFlow {
    <#
    .SYNOPSIS
        Initializes NoteFlow configuration and directory structure.
    .DESCRIPTION
        Creates the NoteFlow config file, default site, archive directory,
        and copies global theme assets.
    .PARAMETER DefaultSite
        Name of the default site to create. Defaults to 'Personal'.
    .PARAMETER SitesRoot
        Root directory for all sites. Defaults to ~/NoteFlow/sites.
    .PARAMETER ArchivePath
        Path for the shared Markdown archive repo. Defaults to ~/NoteFlow/archive.
    .PARAMETER ArchiveRepoUrl
        Remote Git URL for the archive repository (optional).
    .PARAMETER ThemesPath
        Path for global themes. Defaults to ~/NoteFlow/themes.
    .PARAMETER Force
        Overwrite existing config if present.
    #>
    [CmdletBinding()]
    param(
        [string]$DefaultSite = 'Personal',
        [string]$SitesRoot,
        [string]$ArchivePath,
        [string]$ArchiveRepoUrl = '',
        [string]$ThemesPath,
        [switch]$Force
    )

    $noteFlowRoot = Join-Path $HOME 'NoteFlow'

    if ([string]::IsNullOrWhiteSpace($SitesRoot)) {
        $SitesRoot = Join-Path $noteFlowRoot 'sites'
    }
    if ([string]::IsNullOrWhiteSpace($ArchivePath)) {
        $ArchivePath = Join-Path $noteFlowRoot 'archive'
    }
    if ([string]::IsNullOrWhiteSpace($ThemesPath)) {
        $ThemesPath = Join-Path $noteFlowRoot 'themes'
    }

    $configPath = Get-NoteFlowConfigPath

    if ((Test-Path $configPath) -and -not $Force) {
        Write-Warning "NoteFlow is already initialized at $configPath. Use -Force to overwrite."
        return (Read-NoteFlowConfig)
    }

    # Create directories
    $defaultSitePath = Join-Path $SitesRoot $DefaultSite
    $contentPath = Join-Path $defaultSitePath 'content'

    foreach ($dir in @($SitesRoot, $defaultSitePath, $contentPath, $ArchivePath, $ThemesPath)) {
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }

    # Build config
    $config = [PSCustomObject]@{
        version      = '1.0'
        defaultSite  = $DefaultSite
        archiveRepo  = [PSCustomObject]@{
            url       = $ArchiveRepoUrl
            localPath = $ArchivePath
        }
        defaultTheme = 'minimal'
        sites        = @(
            [PSCustomObject]@{
                name        = $DefaultSite
                path        = $defaultSitePath
                lastUpdated = (Get-Date -Format 'o')
            }
        )
        themesPath   = $ThemesPath
    }

    Write-NoteFlowConfig -Config $config

    # Copy bundled themes to global themes path
    $bundledThemes = Join-Path (Split-Path $PSScriptRoot -Parent) 'Themes'
    if (-not (Test-Path $bundledThemes)) {
        $bundledThemes = Join-Path $PSScriptRoot '..' 'Themes'
    }

    if (Test-Path $bundledThemes) {
        $themeFiles = Get-ChildItem -Path $bundledThemes -File -ErrorAction SilentlyContinue
        foreach ($tf in $themeFiles) {
            Copy-Item -Path $tf.FullName -Destination (Join-Path $ThemesPath $tf.Name) -Force
        }
    }

    # Initialize archive git repo
    $gitAvailable = Get-Command git -ErrorAction SilentlyContinue
    if ($gitAvailable) {
        $gitDir = Join-Path $ArchivePath '.git'
        if (-not (Test-Path $gitDir)) {
            Push-Location $ArchivePath
            try {
                & git init 2>&1 | Out-Null
            }
            finally {
                Pop-Location
            }
        }
    }

    # Build initial empty index
    try {
        Build-SiteIndex -SitePath $defaultSitePath -SiteName $DefaultSite -ThemesPath $ThemesPath
    }
    catch {
        Write-Warning "Could not build initial index: $_"
    }

    Write-Host "NoteFlow initialized successfully!" -ForegroundColor Green
    Write-Host "  Config: $configPath"
    Write-Host "  Default site: $DefaultSite ($defaultSitePath)"
    Write-Host "  Archive: $ArchivePath"
    Write-Host "  Themes: $ThemesPath"

    return $config
}
