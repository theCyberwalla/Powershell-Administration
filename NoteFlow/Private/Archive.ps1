# Archive (Git) management for NoteFlow

function Save-ToArchive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$MarkdownContent,

        [Parameter(Mandatory)]
        [string]$SiteName,

        [Parameter(Mandatory)]
        [string]$Slug,

        [Parameter(Mandatory)]
        [PSObject]$Config
    )

    $archivePath = $Config.archiveRepo.localPath
    if ([string]::IsNullOrWhiteSpace($archivePath)) {
        Write-Warning "No archive repo configured. Skipping archive."
        return $null
    }

    # Ensure archive directory exists
    if (-not (Test-Path $archivePath)) {
        New-Item -ItemType Directory -Path $archivePath -Force | Out-Null
    }

    # Initialize git if needed
    $gitDir = Join-Path $archivePath '.git'
    if (-not (Test-Path $gitDir)) {
        $gitAvailable = Get-Command git -ErrorAction SilentlyContinue
        if ($gitAvailable) {
            Push-Location $archivePath
            try {
                & git init 2>&1 | Out-Null
            }
            finally {
                Pop-Location
            }
        }
    }

    # Create site subfolder
    $siteFolder = Join-Path $archivePath ($SiteName.ToLower())
    if (-not (Test-Path $siteFolder)) {
        New-Item -ItemType Directory -Path $siteFolder -Force | Out-Null
    }

    $mdFile = Join-Path $siteFolder "$Slug.md"
    Set-Content -Path $mdFile -Value $MarkdownContent -Encoding UTF8

    # Git commit if available
    $gitAvailable = Get-Command git -ErrorAction SilentlyContinue
    if ($gitAvailable -and (Test-Path $gitDir)) {
        Push-Location $archivePath
        try {
            & git add $mdFile 2>&1 | Out-Null
            & git commit -m "Update $SiteName/$Slug.md" 2>&1 | Out-Null
        }
        finally {
            Pop-Location
        }
    }

    return $mdFile
}

function Get-FromArchive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$SiteName,

        [string]$PageTitle,

        [string]$Slug,

        [Parameter(Mandatory)]
        [PSObject]$Config
    )

    $archivePath = $Config.archiveRepo.localPath
    if ([string]::IsNullOrWhiteSpace($archivePath)) {
        throw "No archive repo configured."
    }

    $siteFolder = Join-Path $archivePath ($SiteName.ToLower())
    if (-not (Test-Path $siteFolder)) {
        throw "No archive found for site '$SiteName'."
    }

    # Try to find by slug first
    if (-not [string]::IsNullOrWhiteSpace($Slug)) {
        $mdFile = Join-Path $siteFolder "$Slug.md"
        if (Test-Path $mdFile) {
            return $mdFile
        }
    }

    # Search by title in frontmatter
    if (-not [string]::IsNullOrWhiteSpace($PageTitle)) {
        $mdFiles = Get-ChildItem -Path $siteFolder -Filter '*.md' -ErrorAction SilentlyContinue
        foreach ($file in $mdFiles) {
            $content = Get-Content -Path $file.FullName -Raw
            $parsed = Parse-Frontmatter -Content $content
            if ($parsed.Frontmatter.ContainsKey('title') -and
                $parsed.Frontmatter['title'] -eq $PageTitle) {
                return $file.FullName
            }
        }

        # Also try slug derived from title
        $derivedSlug = ConvertTo-Slug -Text $PageTitle
        $mdFile = Join-Path $siteFolder "$derivedSlug.md"
        if (Test-Path $mdFile) {
            return $mdFile
        }
    }

    throw "Page not found in archive for site '$SiteName'. Searched for title='$PageTitle', slug='$Slug'."
}
