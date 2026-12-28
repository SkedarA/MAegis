$ErrorActionPreference = 'Stop'
$root = (Get-Item -LiteralPath $PSScriptRoot).Parent.FullName
$python = Join-Path $root 'work\phase1\Scripts\pythonw.exe'
$launcher = Join-Path $PSScriptRoot 'launch.py'
$shortcut = Join-Path ([Environment]::GetFolderPath('Desktop')) 'MAegis.lnk'
foreach ($file in @($python, $launcher, (Join-Path $root 'dist\server\index.js'))) {
    if (-not (Test-Path -LiteralPath $file)) { throw "Missing $file" }
}
$profileFolder = Join-Path $env:LOCALAPPDATA 'MAegis'
$defaultArgs = """$launcher"""
$monitorArgs = "$defaultArgs --monitor-folder ""$profileFolder"""
$shell = New-Object -ComObject WScript.Shell
$link = $shell.CreateShortcut($shortcut)
if ((Test-Path -LiteralPath $shortcut) -and ($link.TargetPath -ne $python -or $link.Arguments -notin @($defaultArgs, $monitorArgs))) {
    throw "Another shortcut already exists at $shortcut"
}
$link.TargetPath = $python
$link.Arguments = if (Test-Path -LiteralPath (Join-Path $profileFolder 'monitor.key')) { $monitorArgs } else { $defaultArgs }
$link.WorkingDirectory = $root
$link.Description = 'MAegis - private domain review'
$link.IconLocation = "$(Join-Path $PSScriptRoot 'maegis.ico'),0"
$link.Save()
Write-Output $shortcut
