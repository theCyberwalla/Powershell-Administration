function Push-Note {
    <#
    .SYNOPSIS
        Publishes a Markdown note to a NoteFlow site.
    .DESCRIPTION
        Reads a Markdown file, parses/merges frontmatter, lints, converts to HTML
        via Pandoc, writes to the site content directory, archives the Markdown,
        and rebuilds the site index.
    .PARAMETER File
        Path to the Markdown file to publish.
    .PARAMETER Site
        Target site name. Falls back to frontmatter, then default site.
    .PARAMETER Section
        Target section. Falls back to frontmatter, then 'General'.
    .PARAMETER Title
        Override title. Falls back to frontmatter, then filename.
    .PARAMETER Tags
        Comma-separated tags. Falls back to frontmatter.
    .PARAMETER DryRun
        Show what would happen without making changes.
    .PARAMETER SkipLint
        Skip Markdown linting.
    .PARAMETER Force
        Skip lint confirmation prompt.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [string]$File,

        [string]$Site,
        [string]$Section,
        [string]$Title,
        [string]$Tags,
        [switch]$DryRun,
        [switch]$SkipLint,
        [switch]$Force
    )

    # Validate file exists
    if (-not (Test-Path $File)) {
        throw "File not found: $File"
    }

    $File = (Resolve-Path $File).Path
    $fileName = Split-Path $File -Leaf

    # Read config
    $config = Read-NoteFlowConfig

    # Read and parse file
    $rawContent = Get-Content -Path $File -Raw
    $parsed = Parse-Frontmatter -Content $rawContent

    # Merge metadata: frontmatter → flags → heuristics
    $meta = Merge-Frontmatter -Parsed $parsed.Frontmatter `
        -Site $Site -Section $Section -Title $Title -Tags $Tags -FileName $fileName

    # Resolve site (from meta, then flag, then default)
    $siteName = if ($meta.ContainsKey('site') -and -not [string]::IsNullOrWhiteSpace($meta['site'])) {
        $meta['site']
    }
    else {
        $config.defaultSite
    }
    $siteObj = Resolve-SiteName -SiteName $siteName -Config $config

    $sectionName = $meta['section']
    $slug = $meta['slug']
    $siteRoot = $siteObj.path

    # Build destination paths
    $sectionDir = Join-Path $siteRoot 'content' $sectionName
    $htmlFileName = "$slug.html"
    $htmlPath = Join-Path $sectionDir $htmlFileName
    $metaJsonPath = Join-Path $sectionDir "$slug.meta.json"

    # Dry run
    if ($DryRun) {
        $archiveDest = Join-Path $config.archiveRepo.localPath ($siteName.ToLower()) "$slug.md"
        $action = if (Test-Path $htmlPath) { 'update' } else { 'create' }
        Write-Host "DRY RUN:" -ForegroundColor Cyan
        Write-Host "  Site: $siteName"
        Write-Host "  Section: $sectionName"
        Write-Host "  Slug: $slug"
        Write-Host "  Title: $($meta['title'])"
        Write-Host "  Tags: $($meta['tags'] -join ', ')"
        Write-Host "  HTML -> $htmlPath ($action)"
        Write-Host "  Archive -> $archiveDest ($action)"
        Write-Host "  Index rebuild: yes"
        return
    }

    # Lint check
    if (-not $SkipLint) {
        $body = $parsed.Body
        $issues = Test-MarkdownLint -Content $body -FilePath $File
        if ($issues.Count -gt 0) {
            Write-Warning "Lint issues found:"
            foreach ($issue in $issues) {
                Write-Warning "  - $issue"
            }
            if (-not $Force) {
                $response = Read-Host "Continue anyway? [y/N]"
                if ($response -notin @('y', 'Y', 'yes', 'Yes')) {
                    Write-Host "Push cancelled." -ForegroundColor Yellow
                    return
                }
            }
        }
    }

    # Ensure section directory exists
    if (-not (Test-Path $sectionDir)) {
        New-Item -ItemType Directory -Path $sectionDir -Force | Out-Null
    }

    # Build full Markdown with updated frontmatter
    $updatedFrontmatter = Build-Frontmatter -Metadata $meta
    $fullMarkdown = "$updatedFrontmatter`n`n$($parsed.Body)"

    # Convert to HTML via Pandoc
    $pandocAvailable = Get-Command pandoc -ErrorAction SilentlyContinue
    if ($pandocAvailable) {
        $tempMd = [System.IO.Path]::GetTempFileName()
        Set-Content -Path $tempMd -Value $parsed.Body -Encoding UTF8

        $themeCssRelPath = "../themes/$($config.defaultTheme).css"
        $pandocArgs = @(
            $tempMd,
            '-f', 'markdown',
            '-t', 'html5',
            '--standalone',
            "--metadata=title:$($meta['title'])",
            "--css=$themeCssRelPath",
            '-o', $htmlPath
        )

        & pandoc @pandocArgs 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            # Fallback: generate HTML manually
            Write-Warning "Pandoc failed. Using built-in HTML conversion."
            $htmlContent = ConvertTo-BasicHtml -Body $parsed.Body -Title $meta['title'] -CssPath $themeCssRelPath
            Set-Content -Path $htmlPath -Value $htmlContent -Encoding UTF8
        }

        Remove-Item $tempMd -Force -ErrorAction SilentlyContinue
    }
    else {
        Write-Warning "Pandoc not found. Using built-in HTML conversion."
        $themeCssRelPath = "../themes/$($config.defaultTheme).css"
        $htmlContent = ConvertTo-BasicHtml -Body $parsed.Body -Title $meta['title'] -CssPath $themeCssRelPath
        Set-Content -Path $htmlPath -Value $htmlContent -Encoding UTF8
    }

    # Write metadata JSON for index builder
    $metaJson = [PSCustomObject]@{
        title   = $meta['title']
        slug    = $meta['slug']
        section = $meta['section']
        tags    = if ($meta['tags'] -is [array]) { $meta['tags'] } else { @($meta['tags']) }
        date    = $meta['date']
        updated = $meta['updated']
        site    = $siteName
    }
    $metaJson | ConvertTo-Json -Depth 5 | Set-Content -Path $metaJsonPath -Encoding UTF8

    # Archive Markdown
    try {
        Save-ToArchive -MarkdownContent $fullMarkdown -SiteName $siteName -Slug $slug -Config $config
    }
    catch {
        Write-Warning "Archive save failed: $_"
    }

    # Update site lastUpdated
    $siteEntry = $config.sites | Where-Object { $_.name -eq $siteName }
    if ($siteEntry) {
        $siteEntry.lastUpdated = (Get-Date -Format 'o')
        Write-NoteFlowConfig -Config $config
    }

    # Rebuild index
    try {
        Build-SiteIndex -SitePath $siteRoot -SiteName $siteName -ThemesPath $config.themesPath -DefaultTheme $config.defaultTheme
    }
    catch {
        Write-Warning "Index rebuild failed: $_"
    }

    Write-Host "Published: $($meta['title'])" -ForegroundColor Green
    Write-Host "  Site: $siteName / $sectionName"
    Write-Host "  HTML: $htmlPath"
    Write-Host "  Slug: $slug"
}

function ConvertTo-BasicHtml {
    [CmdletBinding()]
    param(
        [string]$Body,
        [string]$Title,
        [string]$CssPath
    )

    # Simple Markdown to HTML conversion for when Pandoc is unavailable
    $htmlBody = $Body

    # Convert headings
    $htmlBody = $htmlBody -replace '(?m)^######\s+(.+)$', '<h6>$1</h6>'
    $htmlBody = $htmlBody -replace '(?m)^#####\s+(.+)$', '<h5>$1</h5>'
    $htmlBody = $htmlBody -replace '(?m)^####\s+(.+)$', '<h4>$1</h4>'
    $htmlBody = $htmlBody -replace '(?m)^###\s+(.+)$', '<h3>$1</h3>'
    $htmlBody = $htmlBody -replace '(?m)^##\s+(.+)$', '<h2>$1</h2>'
    $htmlBody = $htmlBody -replace '(?m)^#\s+(.+)$', '<h1>$1</h1>'

    # Convert bold and italic
    $htmlBody = $htmlBody -replace '\*\*\*(.+?)\*\*\*', '<strong><em>$1</em></strong>'
    $htmlBody = $htmlBody -replace '\*\*(.+?)\*\*', '<strong>$1</strong>'
    $htmlBody = $htmlBody -replace '\*(.+?)\*', '<em>$1</em>'

    # Convert links
    $htmlBody = $htmlBody -replace '\[([^\]]+)\]\(([^)]+)\)', '<a href="$2">$1</a>'

    # Convert inline code
    $htmlBody = $htmlBody -replace '`([^`]+)`', '<code>$1</code>'

    # Convert paragraphs (double newlines)
    $htmlBody = $htmlBody -replace '(\r?\n){2,}', "</p>`n<p>"
    $htmlBody = "<p>$htmlBody</p>"

    # Convert line breaks
    $htmlBody = $htmlBody -replace '(?<!</p>)\r?\n(?!<)', "<br>`n"

    return @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>$Title</title>
    <link rel="stylesheet" href="$CssPath">
</head>
<body>
    <article>
        $htmlBody
    </article>
    <script src="../themes/switcher.js"></script>
</body>
</html>
"@
}
