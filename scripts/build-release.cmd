@echo off
cd /d "%~dp0.."
echo Building FerrumTerm (100%% Pure-Rust Native Windows Executable)...
cargo build --release -p ferrumterm-app
if errorlevel 1 exit /b 1
if not exist "release" mkdir "release"
copy /Y "target\release\FerrumTerm.exe" "release\FerrumTerm.exe" >nul
echo.
echo Built successfully (Single-file 100%% Pure Rust, Zero WebView2): release\FerrumTerm.exe
echo Tip: Create an empty "portable.flag" file inside release\ to enable Portable Mode!
