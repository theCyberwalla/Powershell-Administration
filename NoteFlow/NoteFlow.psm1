# NoteFlow v1.0 - Frictionless Markdown → Static Site Publishing
# Load all private (helper) functions first, then public functions

$PrivatePath = Join-Path $PSScriptRoot 'Private'
$PublicPath = Join-Path $PSScriptRoot 'Public'

foreach ($file in (Get-ChildItem -Path $PrivatePath -Filter '*.ps1' -ErrorAction SilentlyContinue)) {
    . $file.FullName
}

foreach ($file in (Get-ChildItem -Path $PublicPath -Filter '*.ps1' -ErrorAction SilentlyContinue)) {
    . $file.FullName
}
