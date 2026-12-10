@echo off
REM Run this file from C:\Projects\nexttransit-erp (double-click or: .\build.bat)
cd /d "%~dp0"
python -m pip install --upgrade pip
python -m pip install cryptography pywebview pyinstaller
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist
del /q *.spec 2>nul
python -c "import license_check as L; assert len(L.PUBLIC_KEY_B64)==43, 'PUBLIC_KEY_B64 missing'; print('Server:', L.LICENSE_SERVER_URL)"
python -m PyInstaller --noconfirm --clean --onefile --windowed --name NextTransit ^
  --add-data "static;static" ^
  --collect-submodules cryptography ^
  --collect-all webview ^
  nexttransit_desktop.py
echo.
echo Done. Your application: dist\NextTransit.exe
pause
