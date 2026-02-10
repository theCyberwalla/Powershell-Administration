function Pull-Note {
    <#
    .SYNOPSIS
        Retrieves a Markdown note from the NoteFlow archive for local editing.
    .DESCRIPTION
        Finds a page in the shared archive by title or slug, copies it locally,
        and ensures frontmatter is present for round-trip editing.
    .PARAMETER Page
        Title or slug of the page to pull.
    .PARAMETER Site
        Site to search in. Falls back to default site.
    .PARAMETER Output
        Local output path. Defaults to current directory with slug-based filename.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [Alias('Page')]
        [string]$PageName,

        [string]$Site,

        [string]$Output
    )

    $config = Read-NoteFlowConfig

    $siteName = if ([string]::IsNullOrWhiteSpace($Site)) { $config.defaultSite } else { $Site }
    $null = Resolve-SiteName -SiteName $siteName -Config $config

    # Try finding in archive
    $archivePath = $null
    try {
        $archivePath = Get-FromArchive -SiteName $siteName -PageTitle $PageName -Config $config
    }
    catch {
        # Try with slug
        $slug = ConvertTo-Slug -Text $PageName
        try {
            $archivePath = Get-FromArchive -SiteName $siteName -Slug $slug -Config $config
        }
        catch {
            throw "Page '$PageName' not found in site '$siteName' archive."
        }
    }

    # Read the archived markdown
    $content = Get-Content -Path $archivePath -Raw
    $parsed = Parse-Frontmatter -Content $content

    # Ensure frontmatter exists
    $hasFrontmatter = $parsed.Frontmatter.Count -gt 0
    if (-not $hasFrontmatter) {
        Write-Host "Added frontmatter to pulled note." -ForegroundColor Yellow
        $slug = ConvertTo-Slug -Text $PageName
        $meta = @{
            site    = $siteName
            section = 'General'
            slug    = $slug
            title   = $PageName
            date    = (Get-Date -Format 'yyyy-MM-dd')
        }
        $frontmatter = Build-Frontmatter -Metadata $meta
        $content = "$frontmatter`n`n$content"
    }

    # Determine output path
    if ([string]::IsNullOrWhiteSpace($Output)) {
        $slug = if ($parsed.Frontmatter.ContainsKey('slug')) {
            $parsed.Frontmatter['slug']
        }
        else {
            ConvertTo-Slug -Text $PageName
        }
        $Output = Join-Path (Get-Location) "$slug.md"
    }

    Set-Content -Path $Output -Value $content -Encoding UTF8

    Write-Host "Pulled: $PageName" -ForegroundColor Green
    Write-Host "  From: $siteName"
    Write-Host "  Saved to: $Output"
    if (-not $hasFrontmatter) {
        Write-Host "  Note: Frontmatter was added automatically." -ForegroundColor Yellow
    }

    return $Output
}
