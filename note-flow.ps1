#!/usr/bin/env pwsh
<#
.SYNOPSIS
    NoteFlow - Frictionless Markdown to static website publishing.
.DESCRIPTION
    Single entry point for the NoteFlow CLI. Dispatches subcommands to the
    NoteFlow module functions.
.EXAMPLE
    ./note-flow.ps1 push .\my-note.md
    ./note-flow.ps1 push .\my-note.md --site YouTube --section Projects --dry-run
    ./note-flow.ps1 pull --page "Video Script Outline" --site YouTube
    ./note-flow.ps1 list --site Personal
    ./note-flow.ps1 list-sites
    ./note-flow.ps1 site add --name Learning
    ./note-flow.ps1 delete --page "Old Note" --site Personal
    ./note-flow.ps1 init
#>

# Do NOT use [CmdletBinding()] or param() with ValueFromRemainingArguments here.
# PowerShell's advanced parameter binding intercepts --flags and paths before
# we can see them.  We need raw $args access for CLI-style dispatching.

# Import the NoteFlow module
$modulePath = Join-Path $PSScriptRoot 'NoteFlow' 'NoteFlow.psd1'
if (-not (Test-Path $modulePath)) {
    Write-Error "NoteFlow module not found at $modulePath"
    exit 1
}

Import-Module $modulePath -Force -DisableNameChecking

# --- Argument parser -----------------------------------------------------------
function Split-NoteFlowArgs {
    param([object[]]$RawArgs)

    $params  = @{}
    $positional = [System.Collections.ArrayList]@()
    $i = 0

    while ($i -lt $RawArgs.Count) {
        $arg = [string]$RawArgs[$i]

        if ($arg -match '^--(.+)$') {
            # Long flag:  --key value  or  --flag
            $name = $Matches[1]
            if (($i + 1) -lt $RawArgs.Count -and [string]$RawArgs[$i + 1] -notmatch '^--') {
                $params[$name] = [string]$RawArgs[$i + 1]
                $i += 2
            }
            else {
                $params[$name] = $true
                $i++
            }
        }
        elseif ($arg -match '^-([a-zA-Z].*)$') {
            # Short / PowerShell-style flag:  -Site YouTube
            $name = $Matches[1]
            if (($i + 1) -lt $RawArgs.Count -and [string]$RawArgs[$i + 1] -notmatch '^-') {
                $params[$name] = [string]$RawArgs[$i + 1]
                $i += 2
            }
            else {
                $params[$name] = $true
                $i++
            }
        }
        else {
            $positional.Add($arg) | Out-Null
            $i++
        }
    }

    return @{ Named = $params; Positional = $positional }
}

# --- Parse raw args ------------------------------------------------------------
$parsed = Split-NoteFlowArgs -RawArgs $args
$Command = if ($parsed.Positional.Count -gt 0) { [string]$parsed.Positional[0] } else { '' }
# Everything after the command word is "sub-positional".
# IMPORTANT: build the array element-by-element and cast to [string[]] so that
# PowerShell never unwraps a single element into a bare string (which would
# cause $subPositional[0] to return a Char instead of a String).
[string[]]$subPositional = @()
if ($parsed.Positional.Count -gt 1) {
    [string[]]$subPositional = @(for ($j = 1; $j -lt $parsed.Positional.Count; $j++) {
        [string]$parsed.Positional[$j]
    })
}

# Helper: case-insensitive key lookup (handles --Site vs --site, -Tags vs --tags)
function Get-Flag {
    param([hashtable]$Map, [string[]]$Names)
    foreach ($n in $Names) {
        foreach ($key in $Map.Keys) {
            if ($key -ieq $n) { return $Map[$key] }
        }
    }
    return $null
}
function Has-Flag {
    param([hashtable]$Map, [string[]]$Names)
    foreach ($n in $Names) {
        foreach ($key in $Map.Keys) {
            if ($key -ieq $n) { return $true }
        }
    }
    return $false
}

# --- Show help if no command ---------------------------------------------------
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
    Write-Host "  config              Show current configuration"
    Write-Host ""
    Write-Host "Options (for push):"
    Write-Host "  --site <name>       Target site (default from config)"
    Write-Host "  --section <name>    Target section"
    Write-Host "  --tags <csv>        Comma-separated tags"
    Write-Host "  --title <text>      Override title"
    Write-Host "  --dry-run           Preview without changes"
    Write-Host "  --skip-lint         Skip Markdown linting"
    Write-Host "  --force             Skip confirmation prompts"
    Write-Host ""
    Write-Host "Run './note-flow.ps1 init' to get started."
    exit 0
}

# --- Dispatch ------------------------------------------------------------------
$n = $parsed.Named          # shorthand

switch ($Command.ToLower()) {

    'init' {
        $splat = @{}
        $v = Get-Flag $n 'site','defaultsite';  if ($v) { $splat['DefaultSite']  = $v }
        $v = Get-Flag $n 'path';                if ($v) { $splat['SitesRoot']    = $v }
        $v = Get-Flag $n 'archive';             if ($v) { $splat['ArchivePath']  = $v }
        $v = Get-Flag $n 'archive-url';         if ($v) { $splat['ArchiveRepoUrl']= $v }
        if (Has-Flag $n 'force')                       { $splat['Force']         = $true }
        Initialize-NoteFlow @splat
    }

    'push' {
        $file = if ($subPositional.Count -gt 0) { $subPositional[0] }
                elseif (Get-Flag $n 'file')     { Get-Flag $n 'file' }
                else { throw "push requires a file argument. Usage: note-flow push <file.md>" }

        $splat = @{ File = $file }
        $v = Get-Flag $n 'site';    if ($v) { $splat['Site']    = $v }
        $v = Get-Flag $n 'section'; if ($v) { $splat['Section'] = $v }
        $v = Get-Flag $n 'title';   if ($v) { $splat['Title']   = $v }
        $v = Get-Flag $n 'tags';    if ($v) { $splat['Tags']    = $v }
        if (Has-Flag $n 'dry-run')         { $splat['DryRun']   = $true }
        if (Has-Flag $n 'skip-lint')       { $splat['SkipLint'] = $true }
        if (Has-Flag $n 'force')           { $splat['Force']    = $true }
        Push-Note @splat
    }

    'pull' {
        $page = if ($subPositional.Count -gt 0)  { $subPositional[0] }
                elseif (Get-Flag $n 'page')      { Get-Flag $n 'page' }
                else { throw "pull requires --page argument. Usage: note-flow pull --page <name>" }

        $splat = @{ PageName = $page }
        $v = Get-Flag $n 'site';   if ($v) { $splat['Site']   = $v }
        $v = Get-Flag $n 'output'; if ($v) { $splat['Output'] = $v }
        Pull-Note @splat
    }

    'list' {
        $splat = @{}
        $v = Get-Flag $n 'site'; if ($v) { $splat['Site'] = $v }
        Get-NoteFlowPages @splat | Format-Table -AutoSize
    }

    'list-sites' {
        Get-NoteFlowSites | Format-Table -AutoSize
    }

    'site' {
        $subCmd = if ($subPositional.Count -gt 0) { $subPositional[0] } else { '' }

        switch ($subCmd.ToLower()) {
            'add' {
                $name = if (Get-Flag $n 'name')              { Get-Flag $n 'name' }
                        elseif ($subPositional.Count -gt 1)  { $subPositional[1] }
                        else { throw "site add requires --name. Usage: note-flow site add --name <name>" }

                $splat = @{ Name = $name }
                $v = Get-Flag $n 'path'; if ($v) { $splat['Path'] = $v }
                Add-NoteFlowSite @splat
            }
            default {
                Write-Host "site subcommands: add"
                Write-Host "  Usage: note-flow site add --name <name> [--path <path>]"
            }
        }
    }

    'delete' {
        $page = if ($subPositional.Count -gt 0)  { $subPositional[0] }
                elseif (Get-Flag $n 'page')      { Get-Flag $n 'page' }
                else { throw "delete requires --page. Usage: note-flow delete --page <name>" }

        $splat = @{ PageName = $page }
        $v = Get-Flag $n 'site'; if ($v) { $splat['Site'] = $v }
        if (Has-Flag $n 'keep-markdown')        { $splat['KeepMarkdown'] = $true }
        if (Has-Flag $n 'force')                { $splat['Force']        = $true }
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
