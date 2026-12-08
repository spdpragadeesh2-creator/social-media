Set-Location -Path $PSScriptRoot
$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    $sysPython = "C:\Users\Pragadeesh\AppData\Local\Programs\Python\Python312\python.exe"
    if (-not (Test-Path $sysPython)) {
        $sysPython = "python"
    }
    & $sysPython -m venv .venv
    & $venvPython -m pip install -r requirements.txt
}
& $venvPython run.py --seed @args
