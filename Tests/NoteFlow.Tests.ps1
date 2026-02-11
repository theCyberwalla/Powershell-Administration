#Requires -Modules Pester

<#
.SYNOPSIS
    Pester tests for NoteFlow v1.0
.DESCRIPTION
    Comprehensive tests covering config, frontmatter, push, pull, site management,
    delete, lint, index building, and edge cases.
#>

BeforeAll {
    # Import the module
    $modulePath = Join-Path $PSScriptRoot '..' 'NoteFlow' 'NoteFlow.psd1'
    Import-Module $modulePath -Force

    # Also dot-source private functions for direct testing
    $privatePath = Join-Path $PSScriptRoot '..' 'NoteFlow' 'Private'
    foreach ($file in (Get-ChildItem -Path $privatePath -Filter '*.ps1')) {
        . $file.FullName
    }

    # Test temp directory
    $script:TestRoot = Join-Path ([System.IO.Path]::GetTempPath()) "NoteFlowTests_$(Get-Random)"
    New-Item -ItemType Directory -Path $script:TestRoot -Force | Out-Null

    # Override HOME for test isolation
    $script:OriginalHome = $env:HOME
    $env:HOME = $script:TestRoot
}

AfterAll {
    $env:HOME = $script:OriginalHome
    if (Test-Path $script:TestRoot) {
        Remove-Item -Path $script:TestRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Config Management' {
    BeforeEach {
        $configPath = Join-Path $script:TestRoot '.NoteFlow' 'config.json'
        if (Test-Path $configPath) { Remove-Item $configPath -Force }
    }

    It 'Get-NoteFlowConfigPath returns correct path' {
        $path = Get-NoteFlowConfigPath
        $path | Should -BeLike "*/.NoteFlow/config.json"
    }

    It 'Read-NoteFlowConfig throws when not initialized' {
        { Read-NoteFlowConfig } | Should -Throw "*not initialized*"
    }

    It 'Write-NoteFlowConfig creates config file' {
        $config = [PSCustomObject]@{
            version     = '1.0'
            defaultSite = 'Test'
            sites       = @()
        }
        Write-NoteFlowConfig -Config $config
        $configPath = Get-NoteFlowConfigPath
        Test-Path $configPath | Should -BeTrue
    }

    It 'Round-trip config read/write preserves data' {
        $config = [PSCustomObject]@{
            version     = '1.0'
            defaultSite = 'MyTestSite'
            archiveRepo = [PSCustomObject]@{
                url       = 'https://example.com/repo.git'
                localPath = '/tmp/test-archive'
            }
            sites       = @(
                [PSCustomObject]@{ name = 'MyTestSite'; path = '/tmp/test-site' }
            )
            themesPath  = '/tmp/test-themes'
        }
        Write-NoteFlowConfig -Config $config
        $loaded = Read-NoteFlowConfig
        $loaded.defaultSite | Should -Be 'MyTestSite'
        $loaded.archiveRepo.url | Should -Be 'https://example.com/repo.git'
        $loaded.sites.Count | Should -Be 1
        $loaded.sites[0].name | Should -Be 'MyTestSite'
    }
}

Describe 'Resolve-SiteName' {
    It 'Returns site when name matches' {
        $config = [PSCustomObject]@{
            defaultSite = 'Personal'
            sites       = @(
                [PSCustomObject]@{ name = 'Personal'; path = '/tmp/p' }
                [PSCustomObject]@{ name = 'Work'; path = '/tmp/w' }
            )
        }
        $site = Resolve-SiteName -SiteName 'Work' -Config $config
        $site.name | Should -Be 'Work'
    }

    It 'Falls back to default site when name is empty' {
        $config = [PSCustomObject]@{
            defaultSite = 'Personal'
            sites       = @(
                [PSCustomObject]@{ name = 'Personal'; path = '/tmp/p' }
            )
        }
        $site = Resolve-SiteName -SiteName '' -Config $config
        $site.name | Should -Be 'Personal'
    }

    It 'Throws when site not found' {
        $config = [PSCustomObject]@{
            defaultSite = 'Personal'
            sites       = @(
                [PSCustomObject]@{ name = 'Personal'; path = '/tmp/p' }
            )
        }
        { Resolve-SiteName -SiteName 'NonExistent' -Config $config } | Should -Throw "*not found*"
    }
}

Describe 'Frontmatter Parsing' {
    It 'Parses valid frontmatter with all fields' {
        $content = @"
---
site: Personal
section: Projects
slug: my-note
title: My Note Title
tags: [youtube, ideas]
date: 2026-02-09
---
# Hello World

Content here.
"@
        $result = Parse-Frontmatter -Content $content
        $result.Frontmatter['site'] | Should -Be 'Personal'
        $result.Frontmatter['section'] | Should -Be 'Projects'
        $result.Frontmatter['slug'] | Should -Be 'my-note'
        $result.Frontmatter['title'] | Should -Be 'My Note Title'
        $result.Frontmatter['tags'] | Should -Contain 'youtube'
        $result.Frontmatter['tags'] | Should -Contain 'ideas'
        $result.Frontmatter['date'] | Should -Be '2026-02-09'
        $result.Body | Should -BeLike "*# Hello World*"
    }

    It 'Returns full content as body when no frontmatter' {
        $content = "# Just a heading`n`nSome content."
        $result = Parse-Frontmatter -Content $content
        $result.Frontmatter.Count | Should -Be 0
        $result.Body | Should -Be $content
    }

    It 'Handles empty frontmatter gracefully' {
        $content = "---`n---`n# Content"
        $result = Parse-Frontmatter -Content $content
        $result.Body | Should -BeLike "*# Content*"
    }
}

Describe 'Build-Frontmatter' {
    It 'Builds valid frontmatter string' {
        $meta = @{
            site    = 'Personal'
            section = 'Projects'
            slug    = 'test-note'
            title   = 'Test Note'
            tags    = @('tag1', 'tag2')
            date    = '2026-02-09'
            updated = '2026-02-10'
        }
        $result = Build-Frontmatter -Metadata $meta
        $result | Should -BeLike "---*"
        $result | Should -Match "site: Personal"
        $result | Should -Match "title: Test Note"
        $result | Should -Match "tags: \[tag1, tag2\]"
    }
}

Describe 'ConvertTo-Slug' {
    It 'Converts title to kebab-case' {
        ConvertTo-Slug -Text 'My Great Title' | Should -Be 'my-great-title'
    }

    It 'Removes special characters' {
        ConvertTo-Slug -Text "Hello! World? #2026" | Should -Be 'hello-world-2026'
    }

    It 'Collapses multiple hyphens' {
        ConvertTo-Slug -Text "Too   Many   Spaces" | Should -Be 'too-many-spaces'
    }

    It 'Trims leading/trailing hyphens' {
        ConvertTo-Slug -Text "  -Leading Trailing-  " | Should -Be 'leading-trailing'
    }
}

Describe 'Merge-Frontmatter' {
    It 'Uses frontmatter values when no flags provided' {
        $parsed = @{ site = 'YouTube'; section = 'Ideas'; title = 'My Idea' }
        $result = Merge-Frontmatter -Parsed $parsed -FileName 'test.md'
        $result['site'] | Should -Be 'YouTube'
        $result['section'] | Should -Be 'Ideas'
        $result['title'] | Should -Be 'My Idea'
    }

    It 'Overrides frontmatter with explicit flags' {
        $parsed = @{ site = 'YouTube'; section = 'Ideas'; title = 'My Idea' }
        $result = Merge-Frontmatter -Parsed $parsed -Site 'Personal' -Section 'Projects' -FileName 'test.md'
        $result['site'] | Should -Be 'Personal'
        $result['section'] | Should -Be 'Projects'
    }

    It 'Falls back to filename for title when missing' {
        $parsed = @{}
        $result = Merge-Frontmatter -Parsed $parsed -FileName 'my-great-note.md'
        $result['title'] | Should -Be 'my-great-note'
    }

    It 'Generates slug from title' {
        $parsed = @{ title = 'Video Script Outline' }
        $result = Merge-Frontmatter -Parsed $parsed -FileName 'test.md'
        $result['slug'] | Should -Be 'video-script-outline'
    }

    It 'Sets default section to General' {
        $parsed = @{}
        $result = Merge-Frontmatter -Parsed $parsed -FileName 'test.md'
        $result['section'] | Should -Be 'General'
    }

    It 'Auto-sets date and updated' {
        $parsed = @{}
        $result = Merge-Frontmatter -Parsed $parsed -FileName 'test.md'
        $result['date'] | Should -Not -BeNullOrEmpty
        $result['updated'] | Should -Not -BeNullOrEmpty
    }

    It 'Parses comma-separated tags from flag' {
        $parsed = @{}
        $result = Merge-Frontmatter -Parsed $parsed -Tags 'youtube, ideas, script' -FileName 'test.md'
        $result['tags'] | Should -HaveCount 3
        $result['tags'] | Should -Contain 'youtube'
        $result['tags'] | Should -Contain 'ideas'
    }
}

Describe 'Markdown Linting' {
    It 'Detects missing H1 heading' {
        $content = "Some content without a heading."
        $issues = Test-MarkdownLint -Content $content -FilePath 'test.md'
        $issues | Should -Contain "*Missing H1*"
    }

    It 'Passes content with H1 heading' {
        $content = "# My Heading`n`nSome content."
        $issues = Test-MarkdownLint -Content $content -FilePath 'test.md'
        ($issues | Where-Object { $_ -like '*Missing H1*' }) | Should -BeNullOrEmpty
    }

    It 'Detects empty link targets' {
        $content = "# Title`n`nClick [here]() for nothing."
        $issues = Test-MarkdownLint -Content $content -FilePath 'test.md'
        ($issues | Where-Object { $_ -like '*Empty link target*' }) | Should -Not -BeNullOrEmpty
    }
}

Describe 'Initialize-NoteFlow' {
    BeforeEach {
        # Clean up
        $noteFlowDir = Join-Path $script:TestRoot 'NoteFlow'
        if (Test-Path $noteFlowDir) { Remove-Item $noteFlowDir -Recurse -Force }
        $configDir = Join-Path $script:TestRoot '.NoteFlow'
        if (Test-Path $configDir) { Remove-Item $configDir -Recurse -Force }
    }

    It 'Creates config and directory structure' {
        $config = Initialize-NoteFlow -DefaultSite 'TestSite'
        $config.defaultSite | Should -Be 'TestSite'
        $config.version | Should -Be '1.0'

        $configPath = Get-NoteFlowConfigPath
        Test-Path $configPath | Should -BeTrue

        $sitePath = $config.sites[0].path
        Test-Path $sitePath | Should -BeTrue
        Test-Path (Join-Path $sitePath 'content') | Should -BeTrue
    }

    It 'Creates archive directory' {
        $config = Initialize-NoteFlow
        Test-Path $config.archiveRepo.localPath | Should -BeTrue
    }

    It 'Warns without -Force on re-init' {
        Initialize-NoteFlow | Out-Null
        $result = Initialize-NoteFlow 3>&1
        # Should return existing config without error
        $result | Should -Not -BeNullOrEmpty
    }

    It 'Overwrites with -Force' {
        Initialize-NoteFlow -DefaultSite 'First' | Out-Null
        $config = Initialize-NoteFlow -DefaultSite 'Second' -Force
        $config.defaultSite | Should -Be 'Second'
    }
}

Describe 'Push-Note' {
    BeforeAll {
        # Clean and reinitialize
        $noteFlowDir = Join-Path $script:TestRoot 'NoteFlow'
        if (Test-Path $noteFlowDir) { Remove-Item $noteFlowDir -Recurse -Force }
        $configDir = Join-Path $script:TestRoot '.NoteFlow'
        if (Test-Path $configDir) { Remove-Item $configDir -Recurse -Force }
        Initialize-NoteFlow -DefaultSite 'Personal' | Out-Null
    }

    It 'Pushes a note with frontmatter' {
        $mdPath = Join-Path $script:TestRoot 'test-push.md'
        $content = @"
---
site: Personal
section: Projects
slug: test-push
title: Test Push Note
tags: [test, push]
date: 2026-02-09
---
# Test Push

This is a test note for pushing.
"@
        Set-Content -Path $mdPath -Value $content -Encoding UTF8
        Push-Note -File $mdPath -SkipLint -Force

        $config = Read-NoteFlowConfig
        $sitePath = ($config.sites | Where-Object { $_.name -eq 'Personal' }).path
        $htmlPath = Join-Path $sitePath 'content' 'Projects' 'test-push.html'
        Test-Path $htmlPath | Should -BeTrue

        $metaPath = Join-Path $sitePath 'content' 'Projects' 'test-push.meta.json'
        Test-Path $metaPath | Should -BeTrue

        $meta = Get-Content $metaPath -Raw | ConvertFrom-Json
        $meta.title | Should -Be 'Test Push Note'
        $meta.slug | Should -Be 'test-push'
    }

    It 'Pushes a note without frontmatter using flags' {
        $mdPath = Join-Path $script:TestRoot 'bare-note.md'
        Set-Content -Path $mdPath -Value "# Bare Note`n`nJust content." -Encoding UTF8
        Push-Note -File $mdPath -Site 'Personal' -Section 'Daily' -Title 'Bare Note' -Tags 'test' -SkipLint -Force

        $config = Read-NoteFlowConfig
        $sitePath = ($config.sites | Where-Object { $_.name -eq 'Personal' }).path
        $htmlPath = Join-Path $sitePath 'content' 'Daily' 'bare-note.html'
        Test-Path $htmlPath | Should -BeTrue
    }

    It 'Archives markdown with frontmatter' {
        $mdPath = Join-Path $script:TestRoot 'archive-test.md'
        $content = @"
---
site: Personal
section: General
slug: archive-test
title: Archive Test
---
# Archive Test

Archived content.
"@
        Set-Content -Path $mdPath -Value $content -Encoding UTF8
        Push-Note -File $mdPath -SkipLint -Force

        $config = Read-NoteFlowConfig
        $archiveMd = Join-Path $config.archiveRepo.localPath 'personal' 'archive-test.md'
        Test-Path $archiveMd | Should -BeTrue

        $archivedContent = Get-Content $archiveMd -Raw
        $archivedContent | Should -Match 'title: Archive Test'
    }

    It 'Dry-run does not create files' {
        $mdPath = Join-Path $script:TestRoot 'dry-run-test.md'
        $content = @"
---
site: Personal
section: DryRun
slug: dry-run-test
title: Dry Run Test
---
# Dry Run

Should not be created.
"@
        Set-Content -Path $mdPath -Value $content -Encoding UTF8
        Push-Note -File $mdPath -DryRun

        $config = Read-NoteFlowConfig
        $sitePath = ($config.sites | Where-Object { $_.name -eq 'Personal' }).path
        $htmlPath = Join-Path $sitePath 'content' 'DryRun' 'dry-run-test.html'
        Test-Path $htmlPath | Should -BeFalse
    }

    It 'Throws when file not found' {
        { Push-Note -File '/nonexistent/file.md' } | Should -Throw "*not found*"
    }

    It 'Rebuilds index after push' {
        $config = Read-NoteFlowConfig
        $sitePath = ($config.sites | Where-Object { $_.name -eq 'Personal' }).path
        $indexPath = Join-Path $sitePath 'index.html'
        Test-Path $indexPath | Should -BeTrue

        $indexContent = Get-Content $indexPath -Raw
        $indexContent | Should -Match 'NoteFlow'
    }
}

Describe 'Pull-Note' {
    BeforeAll {
        # Ensure we have a note in the archive
        $noteFlowDir = Join-Path $script:TestRoot 'NoteFlow'
        if (Test-Path $noteFlowDir) { Remove-Item $noteFlowDir -Recurse -Force }
        $configDir = Join-Path $script:TestRoot '.NoteFlow'
        if (Test-Path $configDir) { Remove-Item $configDir -Recurse -Force }
        Initialize-NoteFlow -DefaultSite 'Personal' | Out-Null

        $mdPath = Join-Path $script:TestRoot 'pull-source.md'
        $content = @"
---
site: Personal
section: Projects
slug: pull-test
title: Pull Test Note
tags: [test]
date: 2026-02-09
---
# Pull Test

Content for pull testing.
"@
        Set-Content -Path $mdPath -Value $content -Encoding UTF8
        Push-Note -File $mdPath -SkipLint -Force
    }

    It 'Pulls a note by title' {
        $outputPath = Join-Path $script:TestRoot 'pulled-note.md'
        $result = Pull-Note -PageName 'Pull Test Note' -Site 'Personal' -Output $outputPath
        Test-Path $outputPath | Should -BeTrue

        $content = Get-Content $outputPath -Raw
        $content | Should -Match 'Pull Test Note'
        $content | Should -Match 'Pull Test'
    }

    It 'Pulls a note by slug' {
        $outputPath = Join-Path $script:TestRoot 'pulled-by-slug.md'
        $result = Pull-Note -PageName 'pull-test' -Site 'Personal' -Output $outputPath
        Test-Path $outputPath | Should -BeTrue
    }

    It 'Adds frontmatter silently if missing' {
        # Create a bare markdown in archive
        $config = Read-NoteFlowConfig
        $barePath = Join-Path $config.archiveRepo.localPath 'personal' 'bare-pull.md'
        Set-Content -Path $barePath -Value "# Bare Content`n`nNo frontmatter here." -Encoding UTF8

        $outputPath = Join-Path $script:TestRoot 'pulled-bare.md'
        $result = Pull-Note -PageName 'bare-pull' -Site 'Personal' -Output $outputPath
        $content = Get-Content $outputPath -Raw
        $content | Should -Match '---'
        $content | Should -Match 'site: Personal'
    }

    It 'Throws when page not found' {
        { Pull-Note -PageName 'Nonexistent Page' -Site 'Personal' } | Should -Throw "*not found*"
    }
}

Describe 'Site Management' {
    BeforeAll {
        $noteFlowDir = Join-Path $script:TestRoot 'NoteFlow'
        if (Test-Path $noteFlowDir) { Remove-Item $noteFlowDir -Recurse -Force }
        $configDir = Join-Path $script:TestRoot '.NoteFlow'
        if (Test-Path $configDir) { Remove-Item $configDir -Recurse -Force }
        Initialize-NoteFlow -DefaultSite 'Personal' | Out-Null
    }

    It 'Add-NoteFlowSite creates a new site' {
        $result = Add-NoteFlowSite -Name 'YouTube'
        $result.name | Should -Be 'YouTube'

        $config = Read-NoteFlowConfig
        $config.sites.Count | Should -Be 2
        ($config.sites | Where-Object { $_.name -eq 'YouTube' }) | Should -Not -BeNullOrEmpty
    }

    It 'Add-NoteFlowSite throws on duplicate' {
        { Add-NoteFlowSite -Name 'Personal' } | Should -Throw "*already exists*"
    }

    It 'Add-NoteFlowSite creates archive subfolder' {
        Add-NoteFlowSite -Name 'WorkDocs' | Out-Null
        $config = Read-NoteFlowConfig
        $archiveSubdir = Join-Path $config.archiveRepo.localPath 'workdocs'
        Test-Path $archiveSubdir | Should -BeTrue
    }

    It 'Get-NoteFlowSites returns all sites' {
        $sites = Get-NoteFlowSites
        $sites.Count | Should -BeGreaterOrEqual 2
        ($sites | Where-Object { $_.Name -eq 'Personal' }).IsDefault | Should -BeTrue
    }

    It 'Get-NoteFlowPages returns pages for a site' {
        # Push a note first
        $mdPath = Join-Path $script:TestRoot 'list-test.md'
        $content = @"
---
site: Personal
section: General
slug: list-test
title: List Test Page
tags: [list, test]
---
# List Test

Content.
"@
        Set-Content -Path $mdPath -Value $content -Encoding UTF8
        Push-Note -File $mdPath -SkipLint -Force

        $pages = Get-NoteFlowPages -Site 'Personal'
        ($pages | Where-Object { $_.Title -eq 'List Test Page' }) | Should -Not -BeNullOrEmpty
    }
}

Describe 'Remove-NotePage' {
    BeforeAll {
        $noteFlowDir = Join-Path $script:TestRoot 'NoteFlow'
        if (Test-Path $noteFlowDir) { Remove-Item $noteFlowDir -Recurse -Force }
        $configDir = Join-Path $script:TestRoot '.NoteFlow'
        if (Test-Path $configDir) { Remove-Item $configDir -Recurse -Force }
        Initialize-NoteFlow -DefaultSite 'Personal' | Out-Null

        # Push a note to delete
        $mdPath = Join-Path $script:TestRoot 'delete-me.md'
        $content = @"
---
site: Personal
section: General
slug: delete-me
title: Delete Me
tags: [test]
---
# Delete Me

This note will be deleted.
"@
        Set-Content -Path $mdPath -Value $content -Encoding UTF8
        Push-Note -File $mdPath -SkipLint -Force
    }

    It 'Removes HTML and archive markdown' {
        Remove-NotePage -PageName 'Delete Me' -Site 'Personal' -Force

        $config = Read-NoteFlowConfig
        $sitePath = ($config.sites | Where-Object { $_.name -eq 'Personal' }).path
        $htmlPath = Join-Path $sitePath 'content' 'General' 'delete-me.html'
        Test-Path $htmlPath | Should -BeFalse

        $archiveMd = Join-Path $config.archiveRepo.localPath 'personal' 'delete-me.md'
        Test-Path $archiveMd | Should -BeFalse
    }

    It 'Keeps markdown with -KeepMarkdown' {
        # Push another note
        $mdPath = Join-Path $script:TestRoot 'keep-md.md'
        $content = @"
---
site: Personal
section: General
slug: keep-md
title: Keep Markdown
---
# Keep Markdown

Keep the archive.
"@
        Set-Content -Path $mdPath -Value $content -Encoding UTF8
        Push-Note -File $mdPath -SkipLint -Force

        Remove-NotePage -PageName 'Keep Markdown' -Site 'Personal' -KeepMarkdown -Force

        $config = Read-NoteFlowConfig
        $sitePath = ($config.sites | Where-Object { $_.name -eq 'Personal' }).path
        $htmlPath = Join-Path $sitePath 'content' 'General' 'keep-md.html'
        Test-Path $htmlPath | Should -BeFalse

        $archiveMd = Join-Path $config.archiveRepo.localPath 'personal' 'keep-md.md'
        Test-Path $archiveMd | Should -BeTrue
    }

    It 'Throws when page not found' {
        { Remove-NotePage -PageName 'Ghost Page' -Site 'Personal' -Force } | Should -Throw "*not found*"
    }
}

Describe 'Index Builder' {
    BeforeAll {
        $noteFlowDir = Join-Path $script:TestRoot 'NoteFlow'
        if (Test-Path $noteFlowDir) { Remove-Item $noteFlowDir -Recurse -Force }
        $configDir = Join-Path $script:TestRoot '.NoteFlow'
        if (Test-Path $configDir) { Remove-Item $configDir -Recurse -Force }
        Initialize-NoteFlow -DefaultSite 'Personal' | Out-Null
    }

    It 'Generates index.html with correct structure' {
        $config = Read-NoteFlowConfig
        $sitePath = ($config.sites | Where-Object { $_.name -eq 'Personal' }).path
        $indexPath = Join-Path $sitePath 'index.html'

        Test-Path $indexPath | Should -BeTrue
        $content = Get-Content $indexPath -Raw
        $content | Should -Match '<html'
        $content | Should -Match 'Personal'
        $content | Should -Match 'NoteFlow'
        $content | Should -Match 'themeToggle'
        $content | Should -Match 'searchBox'
    }

    It 'Index includes pushed pages' {
        $mdPath = Join-Path $script:TestRoot 'index-test.md'
        $content = @"
---
site: Personal
section: Ideas
slug: index-test-page
title: Index Test Page
tags: [indexed, test]
---
# Index Test

Indexed content.
"@
        Set-Content -Path $mdPath -Value $content -Encoding UTF8
        Push-Note -File $mdPath -SkipLint -Force

        $config = Read-NoteFlowConfig
        $sitePath = ($config.sites | Where-Object { $_.name -eq 'Personal' }).path
        $indexHtml = Get-Content (Join-Path $sitePath 'index.html') -Raw
        $indexHtml | Should -Match 'Index Test Page'
        $indexHtml | Should -Match 'indexed'
    }

    It 'Copies theme files to site' {
        $config = Read-NoteFlowConfig
        $sitePath = ($config.sites | Where-Object { $_.name -eq 'Personal' }).path
        $siteThemes = Join-Path $sitePath 'themes'
        Test-Path $siteThemes | Should -BeTrue
    }
}

Describe 'Round-Trip Editing' {
    BeforeAll {
        $noteFlowDir = Join-Path $script:TestRoot 'NoteFlow'
        if (Test-Path $noteFlowDir) { Remove-Item $noteFlowDir -Recurse -Force }
        $configDir = Join-Path $script:TestRoot '.NoteFlow'
        if (Test-Path $configDir) { Remove-Item $configDir -Recurse -Force }
        Initialize-NoteFlow -DefaultSite 'Personal' | Out-Null
    }

    It 'Push → Pull → Edit → Push preserves metadata and updates content' {
        # Step 1: Push original
        $mdPath = Join-Path $script:TestRoot 'roundtrip.md'
        $content = @"
---
site: Personal
section: Projects
slug: roundtrip-test
title: Roundtrip Test
tags: [roundtrip]
date: 2026-02-09
---
# Roundtrip Test

Original content.
"@
        Set-Content -Path $mdPath -Value $content -Encoding UTF8
        Push-Note -File $mdPath -SkipLint -Force

        # Step 2: Pull
        $pulledPath = Join-Path $script:TestRoot 'roundtrip-pulled.md'
        Pull-Note -PageName 'Roundtrip Test' -Site 'Personal' -Output $pulledPath

        $pulledContent = Get-Content $pulledPath -Raw
        $pulledContent | Should -Match 'site: Personal'
        $pulledContent | Should -Match 'slug: roundtrip-test'

        # Step 3: Edit
        $editedContent = $pulledContent -replace 'Original content\.', 'Updated content after round-trip!'
        Set-Content -Path $pulledPath -Value $editedContent -Encoding UTF8

        # Step 4: Re-push (should use frontmatter from file, no extra flags needed)
        Push-Note -File $pulledPath -SkipLint -Force

        # Verify: HTML updated
        $config = Read-NoteFlowConfig
        $sitePath = ($config.sites | Where-Object { $_.name -eq 'Personal' }).path
        $htmlPath = Join-Path $sitePath 'content' 'Projects' 'roundtrip-test.html'
        Test-Path $htmlPath | Should -BeTrue
        $htmlContent = Get-Content $htmlPath -Raw
        $htmlContent | Should -Match 'Updated content after round-trip'

        # Verify: Archive updated
        $archiveMd = Join-Path $config.archiveRepo.localPath 'personal' 'roundtrip-test.md'
        $archivedContent = Get-Content $archiveMd -Raw
        $archivedContent | Should -Match 'Updated content after round-trip'
        $archivedContent | Should -Match 'site: Personal'
    }
}

Describe 'Edge Cases' {
    BeforeAll {
        $noteFlowDir = Join-Path $script:TestRoot 'NoteFlow'
        if (Test-Path $noteFlowDir) { Remove-Item $noteFlowDir -Recurse -Force }
        $configDir = Join-Path $script:TestRoot '.NoteFlow'
        if (Test-Path $configDir) { Remove-Item $configDir -Recurse -Force }
        Initialize-NoteFlow -DefaultSite 'Personal' | Out-Null
    }

    It 'Handles duplicate slugs by updating existing' {
        $mdPath = Join-Path $script:TestRoot 'dup-slug.md'
        $content = @"
---
site: Personal
section: General
slug: duplicate
title: First Version
---
# First

V1.
"@
        Set-Content -Path $mdPath -Value $content -Encoding UTF8
        Push-Note -File $mdPath -SkipLint -Force

        # Push again with same slug but different content
        $content2 = @"
---
site: Personal
section: General
slug: duplicate
title: Second Version
---
# Second

V2.
"@
        Set-Content -Path $mdPath -Value $content2 -Encoding UTF8
        Push-Note -File $mdPath -SkipLint -Force

        $config = Read-NoteFlowConfig
        $sitePath = ($config.sites | Where-Object { $_.name -eq 'Personal' }).path
        $metaPath = Join-Path $sitePath 'content' 'General' 'duplicate.meta.json'
        $meta = Get-Content $metaPath -Raw | ConvertFrom-Json
        $meta.title | Should -Be 'Second Version'
    }

    It 'Handles missing config gracefully' {
        $configPath = Get-NoteFlowConfigPath
        $backup = Get-Content $configPath -Raw
        Remove-Item $configPath -Force

        { Push-Note -File 'any.md' } | Should -Throw "*not initialized*"

        # Restore
        Set-Content -Path $configPath -Value $backup -Encoding UTF8
    }

    It 'ConvertTo-BasicHtml produces valid HTML' {
        $html = ConvertTo-BasicHtml -Body "# Hello`n`nWorld" -Title "Test" -CssPath "style.css"
        $html | Should -Match '<!DOCTYPE html>'
        $html | Should -Match '<title>Test</title>'
        $html | Should -Match '<h1>Hello</h1>'
    }

    It 'Handles special characters in title' {
        $mdPath = Join-Path $script:TestRoot 'special-chars.md'
        $content = @"
---
site: Personal
section: General
slug: special-chars
title: Note with "Quotes" & <Angles>
---
# Special Characters

Content with special chars.
"@
        Set-Content -Path $mdPath -Value $content -Encoding UTF8
        { Push-Note -File $mdPath -SkipLint -Force } | Should -Not -Throw
    }
}
