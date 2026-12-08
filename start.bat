@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" run.py --seed %*
) else (
    "C:\Users\Pragadeesh\AppData\Local\Programs\Python\Python312\python.exe" -m venv .venv
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    ".venv\Scripts\python.exe" run.py --seed %*
)
