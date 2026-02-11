# Index.html builder for NoteFlow sites

function Build-SiteIndex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$SitePath,

        [Parameter(Mandatory)]
        [string]$SiteName,

        [Parameter(Mandatory)]
        [string]$ThemesPath,

        [string]$DefaultTheme = 'minimal'
    )

    $contentPath = Join-Path $SitePath 'content'
    if (-not (Test-Path $contentPath)) {
        New-Item -ItemType Directory -Path $contentPath -Force | Out-Null
    }

    # Collect all HTML pages and extract metadata from companion .meta.json files
    $pages = @()
    $htmlFiles = Get-ChildItem -Path $contentPath -Filter '*.html' -Recurse -ErrorAction SilentlyContinue

    foreach ($htmlFile in $htmlFiles) {
        $metaFile = $htmlFile.FullName -replace '\.html$', '.meta.json'
        $section = $htmlFile.Directory.Name
        if ($section -eq 'content') { $section = 'General' }

        $pageInfo = @{
            Title   = [System.IO.Path]::GetFileNameWithoutExtension($htmlFile.Name)
            Slug    = [System.IO.Path]::GetFileNameWithoutExtension($htmlFile.Name)
            Section = $section
            Tags    = @()
            Date    = $htmlFile.LastWriteTime.ToString('yyyy-MM-dd')
            RelPath = $htmlFile.FullName.Substring($SitePath.Length).TrimStart([IO.Path]::DirectorySeparatorChar, '/')
        }

        if (Test-Path $metaFile) {
            $meta = Get-Content $metaFile -Raw | ConvertFrom-Json
            if ($meta.title) { $pageInfo.Title = $meta.title }
            if ($meta.slug) { $pageInfo.Slug = $meta.slug }
            if ($meta.section) { $pageInfo.Section = $meta.section }
            if ($meta.tags) { $pageInfo.Tags = $meta.tags }
            if ($meta.date) { $pageInfo.Date = $meta.date }
        }

        $pages += [PSCustomObject]$pageInfo
    }

    # Group by section
    $grouped = $pages | Group-Object -Property Section | Sort-Object Name

    # Build page list HTML
    $sectionsHtml = ""
    foreach ($group in $grouped) {
        $sectionName = $group.Name
        $sectionsHtml += "        <section class=`"content-section`" data-section=`"$sectionName`">`n"
        $sectionsHtml += "            <h2>$sectionName</h2>`n"
        $sectionsHtml += "            <ul class=`"page-list`">`n"

        $sortedPages = $group.Group | Sort-Object Date -Descending
        foreach ($page in $sortedPages) {
            $relPath = $page.RelPath -replace '\\', '/'
            $tagsHtml = ""
            foreach ($tag in $page.Tags) {
                $tagsHtml += " <span class=`"tag`">$tag</span>"
            }
            $sectionsHtml += "                <li class=`"page-item`" data-title=`"$($page.Title.ToLower())`" data-tags=`"$(($page.Tags -join ' ').ToLower())`">`n"
            $sectionsHtml += "                    <a href=`"$relPath`">$($page.Title)</a>`n"
            $sectionsHtml += "                    <span class=`"page-date`">$($page.Date)</span>`n"
            if ($tagsHtml) {
                $sectionsHtml += "                    <span class=`"page-tags`">$tagsHtml</span>`n"
            }
            $sectionsHtml += "                </li>`n"
        }

        $sectionsHtml += "            </ul>`n"
        $sectionsHtml += "        </section>`n"
    }

    $pageCount = $pages.Count

    # Read the template
    $templatePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'Templates' 'index.html'
    if (-not (Test-Path $templatePath)) {
        throw "Index template not found at $templatePath"
    }

    $template = Get-Content -Path $templatePath -Raw
    $html = $template
    $html = $html -replace '\{\{SITE_NAME\}\}', $SiteName
    $html = $html -replace '\{\{SECTIONS\}\}', $sectionsHtml
    $html = $html -replace '\{\{PAGE_COUNT\}\}', $pageCount
    $html = $html -replace '\{\{GENERATED_DATE\}\}', (Get-Date -Format 'yyyy-MM-dd HH:mm')
    $html = $html -replace '\{\{DEFAULT_THEME\}\}', $DefaultTheme

    $indexPath = Join-Path $SitePath 'index.html'
    Set-Content -Path $indexPath -Value $html -Encoding UTF8

    # Ensure themes are available in site
    $siteThemesPath = Join-Path $SitePath 'themes'
    if (-not (Test-Path $siteThemesPath)) {
        New-Item -ItemType Directory -Path $siteThemesPath -Force | Out-Null
    }

    if (Test-Path $ThemesPath) {
        $themeFiles = Get-ChildItem -Path $ThemesPath -File -ErrorAction SilentlyContinue
        foreach ($tf in $themeFiles) {
            $dest = Join-Path $siteThemesPath $tf.Name
            Copy-Item -Path $tf.FullName -Destination $dest -Force
        }
    }

    return $indexPath
}
