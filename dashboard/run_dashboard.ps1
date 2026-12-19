$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Python = Join-Path $Root ".venv-win\Scripts\python.exe"
if (-not (Test-Path $Python)) { $Python = (Get-Command python -ErrorAction Stop).Source }
$env:PATH = "$(Split-Path -Parent $Python);$env:PATH"
if (Test-Path "C:\msys64\ucrt64\bin") { $env:PATH = "C:\msys64\ucrt64\bin;$env:PATH" }
& $Python -m streamlit run .\dashboard\app.py --server.address 127.0.0.1 --server.port 8501 --theme.base dark --theme.primaryColor '#69d4c9' --theme.backgroundColor '#0c1522' --theme.secondaryBackgroundColor '#142133' --theme.textColor '#e7effa' --browser.gatherUsageStats false
if ($LASTEXITCODE -ne 0) { throw "Dashboard returned exit code $LASTEXITCODE" }
