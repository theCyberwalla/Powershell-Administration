@{
    RootModule        = 'NoteFlow.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = 'a3f7c8e1-5d2b-4a9f-b6e3-1c8d9f0a2b4e'
    Author            = 'Amir Akbari (@thethreeaces)'
    Description       = 'Frictionless Markdown to organized static website publishing with multi-site support and round-trip editing.'
    PowerShellVersion = '7.0'
    FunctionsToExport = @(
        'Initialize-NoteFlow',
        'Push-Note',
        'Pull-Note',
        'Add-NoteFlowSite',
        'Get-NoteFlowSites',
        'Get-NoteFlowPages',
        'Remove-NotePage',
        'Get-NoteFlowConfig'
    )
    PrivateData       = @{
        PSData = @{
            Tags       = @('Markdown', 'StaticSite', 'Publishing', 'Notes')
            ProjectUri = 'https://github.com/thethreeaces/Powershell-Administration'
        }
    }
}
