# Markdown linting utilities

function Test-MarkdownLint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Content,

        [Parameter(Mandatory)]
        [string]$FilePath
    )

    $issues = @()

    # Check for at least one H1 heading
    if ($Content -notmatch '(?m)^#\s+') {
        $issues += "Missing H1 heading (# Heading). Every note should have at least one top-level heading."
    }

    # Check for broken Markdown link syntax (incomplete links)
    $brokenLinks = [regex]::Matches($Content, '\[([^\]]*)\]\(\s*\)')
    foreach ($match in $brokenLinks) {
        $issues += "Empty link target found: $($match.Value)"
    }

    # Check for unclosed brackets
    $openBrackets = ([regex]::Matches($Content, '\[(?![^\]]*\])')).Count
    if ($openBrackets -gt 0) {
        $issues += "Found $openBrackets unclosed bracket(s) '[' without matching ']'."
    }

    # Test Pandoc dry-run if available
    $pandocAvailable = Get-Command pandoc -ErrorAction SilentlyContinue
    if ($pandocAvailable) {
        try {
            $tempFile = [System.IO.Path]::GetTempFileName()
            Set-Content -Path $tempFile -Value $Content -Encoding UTF8
            $null = & pandoc $tempFile -t html 2>&1
            if ($LASTEXITCODE -ne 0) {
                $issues += "Pandoc conversion encountered errors."
            }
            Remove-Item $tempFile -Force -ErrorAction SilentlyContinue
        }
        catch {
            $issues += "Pandoc validation failed: $_"
        }
    }

    return $issues
}
