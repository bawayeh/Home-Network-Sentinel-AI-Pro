@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv" (
  py -m venv .venv
  call .venv\Scripts\activate
  python -m pip install --upgrade pip
  pip install -r requirements.txt
) else (
  call .venv\Scripts\activate
)
start "" http://127.0.0.1:8765
python app.py
pause
