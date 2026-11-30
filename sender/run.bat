@echo off
REM One-command setup + launch on Windows. Needs Python 3.10+ installed.
cd /d "%~dp0"
python -m pip install -r requirements.txt
echo Opening the app at http://localhost:8501 ...
python -m streamlit run peer_app.py
pause
