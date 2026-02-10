function Remove-NotePage {
    <#
    .SYNOPSIS
        Removes a page from a NoteFlow site.
    .DESCRIPTION
        Deletes the HTML file and optionally the archived Markdown,
        then rebuilds the site index.
    .PARAMETER Page
        Title or slug of the page to remove.
    .PARAMETER Site
        Site to remove from. Falls back to default site.
    .PARAMETER KeepMarkdown
        If set, preserves the Markdown file in the archive.
    .PARAMETER Force
        Skip confirmation prompt.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [Alias('Page')]
        [string]$PageName,

        [string]$Site,

        [switch]$KeepMarkdown,
        [switch]$Force
    )

    $config = Read-NoteFlowConfig
    $siteName = if ([string]::IsNullOrWhiteSpace($Site)) { $config.defaultSite } else { $Site }
    $siteObj = Resolve-SiteName -SiteName $siteName -Config $config

    $contentDir = Join-Path $siteObj.path 'content'
    $slug = ConvertTo-Slug -Text $PageName

    # Find the HTML file
    $htmlFile = $null
    $metaFile = $null

    # Search by slug in meta files
    $metaFiles = Get-ChildItem -Path $contentDir -Filter '*.meta.json' -Recurse -ErrorAction SilentlyContinue
    foreach ($mf in $metaFiles) {
        $meta = Get-Content $mf.FullName -Raw | ConvertFrom-Json
        if ($meta.slug -eq $slug -or $meta.title -eq $PageName) {
            $metaFile = $mf.FullName
            $htmlFile = $mf.FullName -replace '\.meta\.json$', '.html'
            break
        }
    }

    # Fallback: search by filename
    if (-not $htmlFile) {
        $candidates = Get-ChildItem -Path $contentDir -Filter "$slug.html" -Recurse -ErrorAction SilentlyContinue
        if ($candidates) {
            $htmlFile = $candidates[0].FullName
            $metaFile = $htmlFile -replace '\.html$', '.meta.json'
        }
    }

    if (-not $htmlFile -or -not (Test-Path $htmlFile)) {
        throw "Page '$PageName' (slug: $slug) not found in site '$siteName'."
    }

    # Confirmation
    if (-not $Force) {
        $response = Read-Host "Delete '$PageName' from site '$siteName'? [y/N]"
        if ($response -notin @('y', 'Y', 'yes', 'Yes')) {
            Write-Host "Delete cancelled." -ForegroundColor Yellow
            return
        }
    }

    # Delete HTML
    Remove-Item -Path $htmlFile -Force
    Write-Host "Removed HTML: $htmlFile" -ForegroundColor Yellow

    # Delete meta JSON
    if ($metaFile -and (Test-Path $metaFile)) {
        Remove-Item -Path $metaFile -Force
    }

    # Delete archive Markdown if not keeping
    if (-not $KeepMarkdown) {
        $archivePath = $config.archiveRepo.localPath
        if (-not [string]::IsNullOrWhiteSpace($archivePath)) {
            $archiveMd = Join-Path $archivePath ($siteName.ToLower()) "$slug.md"
            if (Test-Path $archiveMd) {
                Remove-Item -Path $archiveMd -Force
                Write-Host "Removed archive: $archiveMd" -ForegroundColor Yellow

                # Git commit the deletion
                $gitAvailable = Get-Command git -ErrorAction SilentlyContinue
                if ($gitAvailable) {
                    $gitDir = Join-Path $archivePath '.git'
                    if (Test-Path $gitDir) {
                        Push-Location $archivePath
                        try {
                            & git add -A 2>&1 | Out-Null
                            & git commit -m "Delete $siteName/$slug.md" 2>&1 | Out-Null
                        }
                        finally {
                            Pop-Location
                        }
                    }
                }
            }
        }
    }
    else {
        Write-Host "Markdown archive preserved (--KeepMarkdown)." -ForegroundColor Cyan
    }

    # Rebuild index
    try {
        Build-SiteIndex -SitePath $siteObj.path -SiteName $siteName -ThemesPath $config.themesPath -DefaultTheme $config.defaultTheme
    }
    catch {
        Write-Warning "Index rebuild failed: $_"
    }

    Write-Host "Page '$PageName' deleted from site '$siteName'." -ForegroundColor Green
}
