@echo off
rem Open the unpack window. Errors stay visible in this console.
setlocal
cd /d "%~dp0"
set "PY=python"
where py >nul 2>nul && set "PY=py -3"
%PY% "%~dp0gui.py" %*
if errorlevel 1 pause
