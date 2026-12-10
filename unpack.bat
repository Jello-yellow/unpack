@echo off
rem Start the unpack tool from a double click or from the command line.
rem Drag an exe onto this file to unpack it. The window stays open at the end.
setlocal
cd /d "%~dp0"
set "PY=python"
where py >nul 2>nul && set "PY=py -3"
%PY% "%~dp0unpack.py" %*
echo.
pause
