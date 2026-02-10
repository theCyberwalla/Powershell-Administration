#!/usr/bin/env pwsh
<#
.SYNOPSIS
    NoteFlow - Frictionless Markdown to static website publishing.
.DESCRIPTION
    Single entry point for the NoteFlow CLI. Dispatches subcommands to the
    NoteFlow module functions.
.EXAMPLE
    ./note-flow.ps1 push .\my-note.md
    ./note-flow.ps1 push .\my-note.md -Site YouTube -Section Projects --dry-run
    ./note-flow.ps1 pull --page "Video Script Outline" --site YouTube
    ./note-flow.ps1 list --site Personal
    ./note-flow.ps1 list-sites
    ./note-flow.ps1 site add --name Learning
    ./note-flow.ps1 delete --page "Old Note" --site Personal
    ./note-flow.ps1 init
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Command,

    [Parameter(Position = 1, ValueFromRemainingArguments)]
    [string[]]$Arguments
)

# Import the NoteFlow module
$modulePath = Join-Path $PSScriptRoot 'NoteFlow' 'NoteFlow.psd1'
if (-not (Test-Path $modulePath)) {
    Write-Error "NoteFlow module not found at $modulePath"
    exit 1
}

Import-Module $modulePath -Force

# Parse named arguments from the remaining args
function ConvertTo-ParamHash {
    param([string[]]$Args)

    $params = @{}
    $positional = @()
    $i = 0

    while ($i -lt $Args.Count) {
        $arg = $Args[$i]

        if ($arg -match '^--?(.+)$') {
            $name = $Matches[1]
            # Handle --flag (boolean) vs --key value
            if (($i + 1) -lt $Args.Count -and $Args[$i + 1] -notmatch '^--?') {
                $params[$name] = $Args[$i + 1]
                $i += 2
            }
            else {
                $params[$name] = $true
                $i++
            }
        }
        else {
            $positional += $arg
            $i++
        }
    }

    return @{ Named = $params; Positional = $positional }
}

if ([string]::IsNullOrWhiteSpace($Command)) {
    Write-Host "NoteFlow v1.0 - Frictionless Markdown Publishing" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Commands:"
    Write-Host "  init                Initialize NoteFlow configuration"
    Write-Host "  push <file>         Publish a Markdown note"
    Write-Host "  pull --page <name>  Retrieve a note for editing"
    Write-Host "  list                List pages in a site"
    Write-Host "  list-sites          List all configured sites"
    Write-Host "  site add --name <n> Add a new site"
    Write-Host "  delete --page <n>   Remove a page"
    Write-Host ""
    Write-Host "Options:"
    Write-Host "  --site <name>       Target site (default from config)"
    Write-Host "  --section <name>    Target section"
    Write-Host "  --tags <csv>        Comma-separated tags"
    Write-Host "  --dry-run           Preview without changes"
    Write-Host "  --force             Skip confirmation prompts"
    Write-Host ""
    Write-Host "Run './note-flow.ps1 init' to get started."
    exit 0
}

$parsed = ConvertTo-ParamHash -Args $Arguments

switch ($Command.ToLower()) {
    'init' {
        $splat = @{}
        if ($parsed.Named.ContainsKey('site'))       { $splat['DefaultSite'] = $parsed.Named['site'] }
        if ($parsed.Named.ContainsKey('path'))       { $splat['SitesRoot'] = $parsed.Named['path'] }
        if ($parsed.Named.ContainsKey('archive'))    { $splat['ArchivePath'] = $parsed.Named['archive'] }
        if ($parsed.Named.ContainsKey('archive-url')){ $splat['ArchiveRepoUrl'] = $parsed.Named['archive-url'] }
        if ($parsed.Named.ContainsKey('force'))      { $splat['Force'] = $true }
        Initialize-NoteFlow @splat
    }

    'push' {
        $file = if ($parsed.Positional.Count -gt 0) { $parsed.Positional[0] }
                elseif ($parsed.Named.ContainsKey('file')) { $parsed.Named['file'] }
                else { throw "push requires a file argument. Usage: note-flow push <file.md>" }

        $splat = @{ File = $file }
        if ($parsed.Named.ContainsKey('site'))      { $splat['Site'] = $parsed.Named['site'] }
        if ($parsed.Named.ContainsKey('section'))   { $splat['Section'] = $parsed.Named['section'] }
        if ($parsed.Named.ContainsKey('title'))     { $splat['Title'] = $parsed.Named['title'] }
        if ($parsed.Named.ContainsKey('tags'))      { $splat['Tags'] = $parsed.Named['tags'] }
        if ($parsed.Named.ContainsKey('dry-run'))   { $splat['DryRun'] = $true }
        if ($parsed.Named.ContainsKey('skip-lint')) { $splat['SkipLint'] = $true }
        if ($parsed.Named.ContainsKey('force'))     { $splat['Force'] = $true }
        Push-Note @splat
    }

    'pull' {
        $page = if ($parsed.Positional.Count -gt 0) { $parsed.Positional[0] }
                elseif ($parsed.Named.ContainsKey('page')) { $parsed.Named['page'] }
                else { throw "pull requires --page argument. Usage: note-flow pull --page <name>" }

        $splat = @{ PageName = $page }
        if ($parsed.Named.ContainsKey('site'))   { $splat['Site'] = $parsed.Named['site'] }
        if ($parsed.Named.ContainsKey('output')) { $splat['Output'] = $parsed.Named['output'] }
        Pull-Note @splat
    }

    'list' {
        $splat = @{}
        if ($parsed.Named.ContainsKey('site')) { $splat['Site'] = $parsed.Named['site'] }
        Get-NoteFlowPages @splat | Format-Table -AutoSize
    }

    'list-sites' {
        Get-NoteFlowSites | Format-Table -AutoSize
    }

    'site' {
        $subCmd = if ($parsed.Positional.Count -gt 0) { $parsed.Positional[0] } else { '' }

        switch ($subCmd.ToLower()) {
            'add' {
                $name = if ($parsed.Named.ContainsKey('name')) { $parsed.Named['name'] }
                        elseif ($parsed.Positional.Count -gt 1) { $parsed.Positional[1] }
                        else { throw "site add requires --name. Usage: note-flow site add --name <name>" }

                $splat = @{ Name = $name }
                if ($parsed.Named.ContainsKey('path')) { $splat['Path'] = $parsed.Named['path'] }
                Add-NoteFlowSite @splat
            }
            default {
                Write-Host "site subcommands: add"
                Write-Host "  Usage: note-flow site add --name <name> [--path <path>]"
            }
        }
    }

    'delete' {
        $page = if ($parsed.Positional.Count -gt 0) { $parsed.Positional[0] }
                elseif ($parsed.Named.ContainsKey('page')) { $parsed.Named['page'] }
                else { throw "delete requires --page. Usage: note-flow delete --page <name>" }

        $splat = @{ PageName = $page }
        if ($parsed.Named.ContainsKey('site'))          { $splat['Site'] = $parsed.Named['site'] }
        if ($parsed.Named.ContainsKey('keep-markdown'))  { $splat['KeepMarkdown'] = $true }
        if ($parsed.Named.ContainsKey('force'))          { $splat['Force'] = $true }
        Remove-NotePage @splat
    }

    'config' {
        Get-NoteFlowConfig | ConvertTo-Json -Depth 10
    }

    default {
        Write-Error "Unknown command: '$Command'. Run './note-flow.ps1' for help."
        exit 1
    }
}
