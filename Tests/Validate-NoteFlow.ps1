#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Validation script for NoteFlow - runs core functionality tests without Pester.
    Use NoteFlow.Tests.ps1 with Pester for full test suite.
#>

$ErrorActionPreference = 'Stop'
$script:TestsPassed = 0
$script:TestsFailed = 0
$script:TestRoot = Join-Path ([System.IO.Path]::GetTempPath()) "NoteFlowValidation_$(Get-Random)"

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        Write-Host "  PASS: $Message" -ForegroundColor Green
        $script:TestsPassed++
    } else {
        Write-Host "  FAIL: $Message" -ForegroundColor Red
        $script:TestsFailed++
    }
}

function Assert-Throw {
    param([scriptblock]$ScriptBlock, [string]$Message)
    $threw = $false
    try { & $ScriptBlock } catch { $threw = $true }
    if ($threw) {
        Write-Host "  PASS: $Message" -ForegroundColor Green
        $script:TestsPassed++
    } else {
        Write-Host "  FAIL: $Message (expected exception)" -ForegroundColor Red
        $script:TestsFailed++
    }
}

# Setup
New-Item -ItemType Directory -Path $script:TestRoot -Force | Out-Null
$originalHome = $env:HOME
$env:HOME = $script:TestRoot

# Import module
$modulePath = Join-Path $PSScriptRoot '..' 'NoteFlow' 'NoteFlow.psd1'
Import-Module $modulePath -Force

# Also load private functions
$privatePath = Join-Path $PSScriptRoot '..' 'NoteFlow' 'Private'
foreach ($file in (Get-ChildItem -Path $privatePath -Filter '*.ps1')) {
    . $file.FullName
}

# Load public functions for access to non-exported helpers like ConvertTo-BasicHtml
$publicPath = Join-Path $PSScriptRoot '..' 'NoteFlow' 'Public'
foreach ($file in (Get-ChildItem -Path $publicPath -Filter '*.ps1')) {
    . $file.FullName
}

try {
    Write-Host "`n=== NoteFlow Validation Tests ===" -ForegroundColor Cyan

    # --- Config Tests ---
    Write-Host "`n[Config Management]" -ForegroundColor Yellow

    # Ensure clean state
    $configPath = Get-NoteFlowConfigPath
    $configDir = Split-Path $configPath -Parent
    if (Test-Path $configDir) { Remove-Item $configDir -Recurse -Force }

    Assert-True ($configPath -like "*/.NoteFlow/config.json") "Config path is correct"
    Assert-Throw { Read-NoteFlowConfig } "Throws when not initialized"

    $config = [PSCustomObject]@{ version = '1.0'; defaultSite = 'Test'; sites = @() }
    Write-NoteFlowConfig -Config $config
    Assert-True (Test-Path (Get-NoteFlowConfigPath)) "Config file created"

    $loaded = Read-NoteFlowConfig
    Assert-True ($loaded.defaultSite -eq 'Test') "Config round-trip preserves data"

    # Clean for next tests
    Remove-Item (Get-NoteFlowConfigPath) -Force

    # --- Frontmatter Tests ---
    Write-Host "`n[Frontmatter Parsing]" -ForegroundColor Yellow

    $content = "---`nsite: Personal`nsection: Projects`nslug: my-note`ntitle: My Note`ntags: [youtube, ideas]`ndate: 2026-02-09`n---`n# Hello World`n`nContent."
    $result = Parse-Frontmatter -Content $content
    Assert-True ($result.Frontmatter['site'] -eq 'Personal') "Parses site"
    Assert-True ($result.Frontmatter['title'] -eq 'My Note') "Parses title"
    Assert-True ($result.Frontmatter['tags'] -contains 'youtube') "Parses tags array"
    Assert-True ($result.Body -match 'Hello World') "Extracts body"

    $noFm = "# Just content`nSome text."
    $result2 = Parse-Frontmatter -Content $noFm
    Assert-True ($result2.Frontmatter.Count -eq 0) "No frontmatter returns empty hashtable"
    Assert-True ($result2.Body -eq $noFm) "Full content returned as body"

    # --- Slug Tests ---
    Write-Host "`n[Slug Generation]" -ForegroundColor Yellow

    Assert-True ((ConvertTo-Slug -Text 'My Great Title') -eq 'my-great-title') "Basic slug"
    Assert-True ((ConvertTo-Slug -Text 'Hello! World? #2026') -eq 'hello-world-2026') "Special chars removed"
    Assert-True ((ConvertTo-Slug -Text 'Too   Many   Spaces') -eq 'too-many-spaces') "Multiple hyphens collapsed"

    # --- Build Frontmatter Tests ---
    Write-Host "`n[Build Frontmatter]" -ForegroundColor Yellow

    $meta = @{ site = 'Personal'; section = 'Projects'; slug = 'test'; title = 'Test'; tags = @('a','b'); date = '2026-02-09'; updated = '2026-02-10' }
    $fm = Build-Frontmatter -Metadata $meta
    Assert-True ($fm -match '---') "Frontmatter has delimiters"
    Assert-True ($fm -match 'site: Personal') "Frontmatter has site"
    Assert-True ($fm -match 'tags: \[a, b\]') "Frontmatter has tags array"

    # --- Merge Frontmatter Tests ---
    Write-Host "`n[Merge Frontmatter]" -ForegroundColor Yellow

    $parsed = @{ site = 'YouTube'; section = 'Ideas'; title = 'My Idea' }
    $merged = Merge-Frontmatter -Parsed $parsed -FileName 'test.md'
    Assert-True ($merged['site'] -eq 'YouTube') "Uses parsed values"

    $merged2 = Merge-Frontmatter -Parsed $parsed -Site 'Personal' -Section 'Projects' -FileName 'test.md'
    Assert-True ($merged2['site'] -eq 'Personal') "Flag overrides frontmatter"
    Assert-True ($merged2['section'] -eq 'Projects') "Section flag overrides"

    $merged3 = Merge-Frontmatter -Parsed @{} -FileName 'my-great-note.md'
    Assert-True ($merged3['title'] -eq 'my-great-note') "Falls back to filename for title"
    Assert-True ($merged3['section'] -eq 'General') "Default section is General"
    Assert-True (-not [string]::IsNullOrWhiteSpace($merged3['date'])) "Auto-sets date"
    Assert-True (-not [string]::IsNullOrWhiteSpace($merged3['updated'])) "Auto-sets updated"

    # --- Lint Tests ---
    Write-Host "`n[Markdown Linting]" -ForegroundColor Yellow

    $issues = Test-MarkdownLint -Content "No heading here." -FilePath 'test.md'
    Assert-True (($issues | Where-Object { $_ -like '*Missing H1*' }).Count -gt 0) "Detects missing H1"

    $issues2 = Test-MarkdownLint -Content "# Title`nContent" -FilePath 'test.md'
    Assert-True (($issues2 | Where-Object { $_ -like '*Missing H1*' }).Count -eq 0) "Passes with H1"

    $issues3 = Test-MarkdownLint -Content "# Title`n[link]()" -FilePath 'test.md'
    Assert-True (($issues3 | Where-Object { $_ -like '*Empty link*' }).Count -gt 0) "Detects empty links"

    # --- Initialize Tests ---
    Write-Host "`n[Initialize-NoteFlow]" -ForegroundColor Yellow

    $noteFlowDir = Join-Path $script:TestRoot 'NoteFlow'
    if (Test-Path $noteFlowDir) { Remove-Item $noteFlowDir -Recurse -Force }
    $configDir = Join-Path $script:TestRoot '.NoteFlow'
    if (Test-Path $configDir) { Remove-Item $configDir -Recurse -Force }

    $initConfig = Initialize-NoteFlow -DefaultSite 'TestSite'
    Assert-True ($initConfig.defaultSite -eq 'TestSite') "Init creates config with default site"
    Assert-True ($initConfig.version -eq '1.0') "Init config version is 1.0"
    Assert-True (Test-Path (Get-NoteFlowConfigPath)) "Config file exists after init"
    Assert-True (Test-Path $initConfig.sites[0].path) "Site directory created"
    Assert-True (Test-Path (Join-Path $initConfig.sites[0].path 'content')) "Content directory created"
    Assert-True (Test-Path $initConfig.archiveRepo.localPath) "Archive directory created"

    # --- Push Tests ---
    Write-Host "`n[Push-Note]" -ForegroundColor Yellow

    $mdPath = Join-Path $script:TestRoot 'test-push.md'
    $mdContent = "---`nsite: TestSite`nsection: Projects`nslug: test-push`ntitle: Test Push Note`ntags: [test, push]`ndate: 2026-02-09`n---`n# Test Push`n`nThis is test content."
    Set-Content -Path $mdPath -Value $mdContent -Encoding UTF8
    Push-Note -File $mdPath -SkipLint -Force

    $sitePath = $initConfig.sites[0].path
    $htmlPath = Join-Path $sitePath 'content' 'Projects' 'test-push.html'
    Assert-True (Test-Path $htmlPath) "HTML file created"

    $metaPath = Join-Path $sitePath 'content' 'Projects' 'test-push.meta.json'
    Assert-True (Test-Path $metaPath) "Meta JSON created"

    $metaData = Get-Content $metaPath -Raw | ConvertFrom-Json
    Assert-True ($metaData.title -eq 'Test Push Note') "Meta title correct"
    Assert-True ($metaData.slug -eq 'test-push') "Meta slug correct"

    $archiveMd = Join-Path $initConfig.archiveRepo.localPath 'testsite' 'test-push.md'
    Assert-True (Test-Path $archiveMd) "Archive markdown created"

    $indexPath = Join-Path $sitePath 'index.html'
    Assert-True (Test-Path $indexPath) "Index rebuilt"

    $indexContent = Get-Content $indexPath -Raw
    Assert-True ($indexContent -match 'Test Push Note') "Index contains page title"

    # --- Dry Run ---
    Write-Host "`n[Dry Run]" -ForegroundColor Yellow

    $dryPath = Join-Path $script:TestRoot 'dry-run.md'
    Set-Content -Path $dryPath -Value "---`nsite: TestSite`nsection: DryRun`nslug: dry-test`ntitle: Dry Test`n---`n# Dry`nContent." -Encoding UTF8
    Push-Note -File $dryPath -DryRun

    $dryHtml = Join-Path $sitePath 'content' 'DryRun' 'dry-test.html'
    Assert-True (-not (Test-Path $dryHtml)) "Dry run does not create files"

    # --- Push without frontmatter ---
    Write-Host "`n[Push without frontmatter]" -ForegroundColor Yellow

    $barePath = Join-Path $script:TestRoot 'bare-note.md'
    Set-Content -Path $barePath -Value "# Bare Note`n`nJust content." -Encoding UTF8
    Push-Note -File $barePath -Site 'TestSite' -Section 'Daily' -Title 'Bare Note' -Tags 'test' -SkipLint -Force

    $bareHtml = Join-Path $sitePath 'content' 'Daily' 'bare-note.html'
    Assert-True (Test-Path $bareHtml) "Push without frontmatter creates HTML"

    # --- Pull Tests ---
    Write-Host "`n[Pull-Note]" -ForegroundColor Yellow

    $pullOutput = Join-Path $script:TestRoot 'pulled.md'
    Pull-Note -PageName 'Test Push Note' -Site 'TestSite' -Output $pullOutput
    Assert-True (Test-Path $pullOutput) "Pull creates local file"

    $pulledContent = Get-Content $pullOutput -Raw
    Assert-True ($pulledContent -match 'Test Push Note') "Pulled content has title"
    Assert-True ($pulledContent -match 'site: TestSite') "Pulled content has frontmatter"

    # Pull and add frontmatter to bare file
    $bareArchive = Join-Path $initConfig.archiveRepo.localPath 'testsite' 'bare-fm-test.md'
    Set-Content -Path $bareArchive -Value "# Bare Content`n`nNo frontmatter." -Encoding UTF8

    $pullBare = Join-Path $script:TestRoot 'pulled-bare.md'
    Pull-Note -PageName 'bare-fm-test' -Site 'TestSite' -Output $pullBare
    $barePulled = Get-Content $pullBare -Raw
    Assert-True ($barePulled -match '---') "Pull adds frontmatter to bare file"

    Assert-Throw { Pull-Note -PageName 'Nonexistent Page' -Site 'TestSite' } "Pull throws for missing page"

    # --- Site Management ---
    Write-Host "`n[Site Management]" -ForegroundColor Yellow

    $newSite = Add-NoteFlowSite -Name 'YouTube'
    Assert-True ($newSite.name -eq 'YouTube') "Add site returns new site"

    $config = Read-NoteFlowConfig
    Assert-True ($config.sites.Count -eq 2) "Config has 2 sites"

    Assert-Throw { Add-NoteFlowSite -Name 'TestSite' } "Throws on duplicate site"

    $sites = Get-NoteFlowSites
    Assert-True ($sites.Count -ge 2) "List sites returns all sites"
    Assert-True (($sites | Where-Object { $_.IsDefault }).Name -eq 'TestSite') "Default site identified"

    $pages = Get-NoteFlowPages -Site 'TestSite'
    Assert-True (($pages | Where-Object { $_.Title -eq 'Test Push Note' }) -ne $null) "List pages finds pushed page"

    # --- Delete ---
    Write-Host "`n[Delete Page]" -ForegroundColor Yellow

    # Push a note to delete
    $delPath = Join-Path $script:TestRoot 'delete-me.md'
    Set-Content -Path $delPath -Value "---`nsite: TestSite`nsection: General`nslug: delete-me`ntitle: Delete Me`n---`n# Delete Me`nContent." -Encoding UTF8
    Push-Note -File $delPath -SkipLint -Force

    $delHtml = Join-Path $sitePath 'content' 'General' 'delete-me.html'
    Assert-True (Test-Path $delHtml) "Delete target exists before deletion"

    Remove-NotePage -PageName 'Delete Me' -Site 'TestSite' -Force
    Assert-True (-not (Test-Path $delHtml)) "HTML deleted"

    $delArchive = Join-Path $initConfig.archiveRepo.localPath 'testsite' 'delete-me.md'
    Assert-True (-not (Test-Path $delArchive)) "Archive deleted"

    Assert-Throw { Remove-NotePage -PageName 'Ghost' -Site 'TestSite' -Force } "Delete throws for missing page"

    # --- Round-Trip ---
    Write-Host "`n[Round-Trip Editing]" -ForegroundColor Yellow

    $rtPath = Join-Path $script:TestRoot 'roundtrip.md'
    Set-Content -Path $rtPath -Value "---`nsite: TestSite`nsection: Projects`nslug: roundtrip-test`ntitle: Roundtrip Test`ntags: [roundtrip]`ndate: 2026-02-09`n---`n# Roundtrip`n`nOriginal content." -Encoding UTF8
    Push-Note -File $rtPath -SkipLint -Force

    $rtPulled = Join-Path $script:TestRoot 'rt-pulled.md'
    Pull-Note -PageName 'Roundtrip Test' -Site 'TestSite' -Output $rtPulled

    $rtContent = Get-Content $rtPulled -Raw
    $rtEdited = $rtContent -replace 'Original content\.', 'Updated content!'
    Set-Content -Path $rtPulled -Value $rtEdited -Encoding UTF8

    Push-Note -File $rtPulled -SkipLint -Force

    $rtHtml = Join-Path $sitePath 'content' 'Projects' 'roundtrip-test.html'
    $rtHtmlContent = Get-Content $rtHtml -Raw
    Assert-True ($rtHtmlContent -match 'Updated content') "Round-trip updates HTML content"

    $rtArchive = Join-Path $initConfig.archiveRepo.localPath 'testsite' 'roundtrip-test.md'
    $rtArchiveContent = Get-Content $rtArchive -Raw
    Assert-True ($rtArchiveContent -match 'Updated content') "Round-trip updates archive"
    Assert-True ($rtArchiveContent -match 'site: TestSite') "Round-trip preserves metadata"

    # --- Edge: ConvertTo-BasicHtml ---
    Write-Host "`n[Edge Cases]" -ForegroundColor Yellow

    $html = ConvertTo-BasicHtml -Body "# Hello`n`nWorld" -Title "Test" -CssPath "style.css"
    Assert-True ($html -match '<!DOCTYPE html>') "Basic HTML has doctype"
    Assert-True ($html -match '<title>Test</title>') "Basic HTML has title"
    Assert-True ($html -match '<h1>Hello</h1>') "Basic HTML converts headings"

    # --- Summary ---
    Write-Host "`n=== Results ===" -ForegroundColor Cyan
    Write-Host "Passed: $($script:TestsPassed)" -ForegroundColor Green
    Write-Host "Failed: $($script:TestsFailed)" -ForegroundColor $(if ($script:TestsFailed -gt 0) { 'Red' } else { 'Green' })
    Write-Host "Total:  $($script:TestsPassed + $script:TestsFailed)" -ForegroundColor Cyan

} finally {
    $env:HOME = $originalHome
    if (Test-Path $script:TestRoot) {
        Remove-Item -Path $script:TestRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($script:TestsFailed -gt 0) {
    exit 1
}
