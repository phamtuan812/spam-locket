@echo off
chcp 65001 >nul
python PVTA-SpamLocket.py %*
if "%~1"=="" pause
