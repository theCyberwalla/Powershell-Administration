# Frontmatter parsing and writing utilities

function Parse-Frontmatter {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Content
    )

    $result = @{
        Frontmatter = @{}
        Body        = $Content
    }

    if ($Content -match '(?s)\A---\r?\n(.+?)\r?\n---\r?\n(.*)') {
        $yamlBlock = $Matches[1]
        $result.Body = $Matches[2]

        foreach ($line in ($yamlBlock -split '\r?\n')) {
            if ($line -match '^\s*(\w[\w-]*)\s*:\s*\[(.+)\]\s*$') {
                # Array value: tags: [a, b, c]
                $key = $Matches[1].Trim()
                $values = $Matches[2] -split '\s*,\s*' | ForEach-Object { $_.Trim() }
                $result.Frontmatter[$key] = $values
            }
            elseif ($line -match '^\s*(\w[\w-]*)\s*:\s*(.+)$') {
                $key = $Matches[1].Trim()
                $val = $Matches[2].Trim().Trim('"').Trim("'")
                $result.Frontmatter[$key] = $val
            }
        }
    }

    return $result
}

function Build-Frontmatter {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Metadata
    )

    $lines = @('---')

    # Ordered keys for consistency
    $orderedKeys = @('site', 'section', 'slug', 'title', 'tags', 'date', 'updated')
    $written = @{}

    foreach ($key in $orderedKeys) {
        if ($Metadata.ContainsKey($key)) {
            $val = $Metadata[$key]
            if ($val -is [array]) {
                $lines += "$key`: [$($val -join ', ')]"
            }
            else {
                $lines += "$key`: $val"
            }
            $written[$key] = $true
        }
    }

    # Write any remaining keys not in ordered list
    foreach ($key in $Metadata.Keys) {
        if (-not $written.ContainsKey($key)) {
            $val = $Metadata[$key]
            if ($val -is [array]) {
                $lines += "$key`: [$($val -join ', ')]"
            }
            else {
                $lines += "$key`: $val"
            }
        }
    }

    $lines += '---'
    return ($lines -join "`n")
}

function ConvertTo-Slug {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Text
    )

    $slug = $Text.ToLower()
    $slug = $slug -replace '[^a-z0-9\s-]', ''
    $slug = $slug -replace '\s+', '-'
    $slug = $slug -replace '-+', '-'
    $slug = $slug.Trim('-')
    return $slug
}

function Merge-Frontmatter {
    [CmdletBinding()]
    param(
        [hashtable]$Parsed,
        [string]$Site,
        [string]$Section,
        [string]$Title,
        [string]$Tags,
        [string]$FileName
    )

    $meta = @{}

    # Start with parsed frontmatter
    foreach ($key in $Parsed.Keys) {
        $meta[$key] = $Parsed[$key]
    }

    # Override with explicit parameters if provided
    if (-not [string]::IsNullOrWhiteSpace($Site)) { $meta['site'] = $Site }
    if (-not [string]::IsNullOrWhiteSpace($Section)) { $meta['section'] = $Section }
    if (-not [string]::IsNullOrWhiteSpace($Title)) { $meta['title'] = $Title }

    if (-not [string]::IsNullOrWhiteSpace($Tags)) {
        $meta['tags'] = ($Tags -split '\s*,\s*') | ForEach-Object { $_.Trim() }
    }

    # Heuristic fallbacks
    if (-not $meta.ContainsKey('title') -or [string]::IsNullOrWhiteSpace($meta['title'])) {
        $meta['title'] = [System.IO.Path]::GetFileNameWithoutExtension($FileName)
    }

    if (-not $meta.ContainsKey('slug') -or [string]::IsNullOrWhiteSpace($meta['slug'])) {
        $meta['slug'] = ConvertTo-Slug -Text $meta['title']
    }

    if (-not $meta.ContainsKey('section') -or [string]::IsNullOrWhiteSpace($meta['section'])) {
        $meta['section'] = 'General'
    }

    if (-not $meta.ContainsKey('date') -or [string]::IsNullOrWhiteSpace($meta['date'])) {
        $meta['date'] = (Get-Date -Format 'yyyy-MM-dd')
    }

    $meta['updated'] = (Get-Date -Format 'yyyy-MM-dd')

    return $meta
}
