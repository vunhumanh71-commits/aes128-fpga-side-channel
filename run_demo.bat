@echo off
chcp 65001 >nul
cd /d "%~dp0"
REM Demo 1 cham: run_demo.bat  |  them tham so: run_demo.bat --text "xin chao" --n 3000 --live-delay 0.08
python py\run_full_demo.py %*
pause
