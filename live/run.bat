@echo off
REM Launch a live-voice GUI.  Usage:  run.bat sender|receiver|mitm [port]
cd /d "%~dp0"
set role=%1
if "%role%"=="" set role=receiver
set port=%2
if "%port%"=="" set port=8601
if "%role%"=="sender"   set app=gui_sender.py
if "%role%"=="receiver" set app=gui_receiver.py
if "%role%"=="mitm"     set app=gui_mitm.py
if not defined app (
  echo usage: run.bat sender^|receiver^|mitm [port]
  exit /b 1
)
python -m pip install --quiet -r requirements.txt
echo Opening the %role% GUI at http://localhost:%port% ...
python -m streamlit run %app% --server.port %port%
