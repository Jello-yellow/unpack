@echo off
rem Make one unpack.exe in dist\. Needs: py -m pip install pyinstaller pillow
cd /d "%~dp0"
set PY=py -3
where py >nul 2>nul || set PY=python
%PY% -c "from PIL import Image; im = Image.open('assets/icon.png'); im.save('assets/icon.ico', sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])"
%PY% -m PyInstaller --noconfirm --clean --onefile --windowed --name unpack ^
  --icon assets/icon.ico --add-data "assets;assets" gui.py
echo.
echo Built dist\unpack.exe
pause
