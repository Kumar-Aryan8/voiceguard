@echo off
setlocal
cd /d "%~dp0"
if not exist build mkdir build
docker build --tag voiceguard:1.0.0 .
if errorlevel 1 exit /b %ERRORLEVEL%
docker run --rm --volume "%CD%\build:/app/build" voiceguard:1.0.0
exit /b %ERRORLEVEL%
