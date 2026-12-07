@echo off
REM Launch a live-voice GUI.  Usage:  run.bat sender   (or receiver / mitm)
cd /d "%~dp0"
set role=%1
if "%role%"=="" set role=receiver
if "%role%"=="sender"   set app=gui_sender.py
if "%role%"=="receiver" set app=gui_receiver.py
if "%role%"=="mitm"     set app=gui_mitm.py
python -m pip install --quiet -r requirements.txt
echo Opening the %role% GUI at http://localhost:8601 ...
python -m streamlit run %app% --server.port 8601
