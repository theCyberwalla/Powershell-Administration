function Add-NoteFlowSite {
    <#
    .SYNOPSIS
        Adds a new site to NoteFlow.
    .DESCRIPTION
        Creates the site directory structure and registers it in the config.
    .PARAMETER Name
        Name of the new site.
    .PARAMETER Path
        Custom path for the site. Defaults to the sites root from config.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [string]$Name,

        [string]$Path
    )

    $config = Read-NoteFlowConfig

    # Check for duplicate
    $existing = $config.sites | Where-Object { $_.name -eq $Name }
    if ($existing) {
        throw "Site '$Name' already exists at $($existing.path)."
    }

    # Determine path
    if ([string]::IsNullOrWhiteSpace($Path)) {
        $existingSite = $config.sites | Select-Object -First 1
        if ($existingSite) {
            $sitesRoot = Split-Path $existingSite.path -Parent
        }
        else {
            $sitesRoot = Join-Path $HOME 'NoteFlow' 'sites'
        }
        $Path = Join-Path $sitesRoot $Name
    }

    # Create directories
    $contentDir = Join-Path $Path 'content'
    if (-not (Test-Path $contentDir)) {
        New-Item -ItemType Directory -Path $contentDir -Force | Out-Null
    }

    # Create archive subfolder
    $archivePath = $config.archiveRepo.localPath
    if (-not [string]::IsNullOrWhiteSpace($archivePath)) {
        $archiveSiteDir = Join-Path $archivePath ($Name.ToLower())
        if (-not (Test-Path $archiveSiteDir)) {
            New-Item -ItemType Directory -Path $archiveSiteDir -Force | Out-Null
        }
    }

    # Add to config
    $newSite = [PSCustomObject]@{
        name        = $Name
        path        = $Path
        lastUpdated = (Get-Date -Format 'o')
    }

    $sitesList = [System.Collections.ArrayList]@($config.sites)
    $sitesList.Add($newSite) | Out-Null
    $config.sites = $sitesList.ToArray()

    Write-NoteFlowConfig -Config $config

    # Build initial index
    try {
        Build-SiteIndex -SitePath $Path -SiteName $Name -ThemesPath $config.themesPath -DefaultTheme $config.defaultTheme
    }
    catch {
        Write-Warning "Could not build initial index: $_"
    }

    Write-Host "Site '$Name' created at $Path" -ForegroundColor Green
    return $newSite
}

function Get-NoteFlowSites {
    <#
    .SYNOPSIS
        Lists all configured NoteFlow sites.
    .DESCRIPTION
        Displays a table of all sites with their name, path, last updated time,
        and page count.
    #>
    [CmdletBinding()]
    param()

    $config = Read-NoteFlowConfig

    $results = foreach ($site in $config.sites) {
        $pageCount = 0
        $contentDir = Join-Path $site.path 'content'
        if (Test-Path $contentDir) {
            $pageCount = (Get-ChildItem -Path $contentDir -Filter '*.html' -Recurse -ErrorAction SilentlyContinue).Count
        }

        [PSCustomObject]@{
            Name        = $site.name
            Path        = $site.path
            LastUpdated = $site.lastUpdated
            PageCount   = $pageCount
            IsDefault   = ($site.name -eq $config.defaultSite)
        }
    }

    return $results
}

function Get-NoteFlowPages {
    <#
    .SYNOPSIS
        Lists pages in a NoteFlow site.
    .DESCRIPTION
        Shows all pages grouped by section, with title, slug, tags, and date.
    .PARAMETER Site
        Site to list pages from. Falls back to default site.
    #>
    [CmdletBinding()]
    param(
        [string]$Site
    )

    $config = Read-NoteFlowConfig
    $siteName = if ([string]::IsNullOrWhiteSpace($Site)) { $config.defaultSite } else { $Site }
    $siteObj = Resolve-SiteName -SiteName $siteName -Config $config

    $contentDir = Join-Path $siteObj.path 'content'
    if (-not (Test-Path $contentDir)) {
        Write-Host "No content found for site '$siteName'." -ForegroundColor Yellow
        return @()
    }

    $pages = @()
    $metaFiles = Get-ChildItem -Path $contentDir -Filter '*.meta.json' -Recurse -ErrorAction SilentlyContinue

    foreach ($metaFile in $metaFiles) {
        $meta = Get-Content $metaFile.FullName -Raw | ConvertFrom-Json
        $section = $metaFile.Directory.Name
        if ($section -eq 'content') { $section = 'General' }

        $pages += [PSCustomObject]@{
            Title   = $meta.title
            Slug    = $meta.slug
            Section = if ($meta.section) { $meta.section } else { $section }
            Tags    = if ($meta.tags) { $meta.tags -join ', ' } else { '' }
            Date    = $meta.date
            Updated = $meta.updated
        }
    }

    return $pages | Sort-Object Section, Date
}

function Get-NoteFlowConfig {
    <#
    .SYNOPSIS
        Returns the current NoteFlow configuration.
    #>
    [CmdletBinding()]
    param()

    return Read-NoteFlowConfig
}
