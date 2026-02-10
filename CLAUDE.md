# CLAUDE.md - AI Assistant Guide for Powershell-Administration

## Repository Overview

A collection of PowerShell scripts for Windows system administration and monitoring tasks. Currently contains utilities for querying Windows Event Log data.

## Codebase Structure

```
Powershell-Administration/
├── CLAUDE.md                  # This file - AI assistant guidance
└── get-screenlocks.ps1        # Query workstation lock/unlock events from Windows Event Log
```

This is a flat repository structure with standalone PowerShell scripts at the root level. There are no modules, manifests, or subdirectories.

## Scripts

### get-screenlocks.ps1

Retrieves workstation lock (Event ID 4800) and unlock (Event ID 4801) events from the Windows Security Event Log. Requires administrator privileges to access the Security log.

**Parameters:** `$logName` (default: "Security"), `$eventIdLock` (4800), `$eventIdUnlock` (4801), `$maxEvents` (50)

## Development Conventions

### PowerShell Script Standards

- **Naming:** Scripts use lowercase-kebab-case filenames (e.g., `get-screenlocks.ps1`)
- **Functions:** Follow the PowerShell `Verb-Noun` naming convention (e.g., `Get-UserLockUnlockEvents`)
- **Parameters:** Defined in `param()` blocks with explicit types (`[string]`, `[int]`) and default values
- **Output:** Use `Write-Output` for results (not `Write-Host`)
- **Comments:** Inline comments to explain non-obvious logic; header comment describing the script purpose

### Code Patterns

- Scripts define functions then call them at the end of the file
- Parameters use PowerShell type annotations and sensible defaults
- No external module dependencies - scripts rely on built-in Windows PowerShell cmdlets
- Target environment is Windows PowerShell with access to Windows-specific APIs (`Get-WinEvent`)

## Requirements

- **Runtime:** Windows PowerShell 5.1+ or PowerShell 7+ (on Windows)
- **Privileges:** Some scripts require elevated/administrator access (e.g., Security Event Log queries)
- **OS:** Windows (scripts use Windows-specific cmdlets and Event Log APIs)

## Testing

No test framework is currently configured. When adding tests, consider using [Pester](https://pester.dev/) (the standard PowerShell testing framework).

## When Contributing New Scripts

1. Place scripts in the repository root
2. Use lowercase-kebab-case for filenames
3. Follow `Verb-Noun` naming for functions (use approved PowerShell verbs)
4. Include a comment at the top describing what the script does
5. Define parameters with types and default values in `param()` blocks
6. Keep scripts self-contained with no external module dependencies where possible
