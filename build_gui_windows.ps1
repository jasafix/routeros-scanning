# Build Windows one-file GUI: tools\dist\MikroTrick-GUI.exe
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$venv = ".build-venv-win"
if (-not (Test-Path "$venv\Scripts\python.exe")) {
  py -m venv $venv
}
& "$venv\Scripts\python.exe" -m pip install --quiet --upgrade pip
& "$venv\Scripts\python.exe" -m pip install --quiet -r requirements-mikrotrick.txt pyinstaller
& "$venv\Scripts\python.exe" -m PyInstaller `
  --noconfirm --clean --onefile --windowed `
  --name MikroTrick-GUI `
  --icon mikrotrick.ico `
  --paths $PSScriptRoot `
  --hidden-import mikrotrick_bypass `
  --hidden-import mikrotrick_runner `
  --hidden-import mikrotrick_qt `
  --hidden-import mikrotrick_web `
  mikrotrick_gui.py

Write-Host "[+] Build OK: $PSScriptRoot\dist\MikroTrick-GUI.exe"
