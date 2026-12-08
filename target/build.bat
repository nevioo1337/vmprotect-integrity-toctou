@echo off
setlocal
pushd "%~dp0"

where cl >nul 2>nul
if %errorlevel%==0 goto :havemsvc

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto :configure
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -property installationPath 2^>nul`) do set "VSDIR=%%i"
if not defined VSDIR goto :configure
if not exist "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" goto :configure
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>nul
where cl >nul 2>nul
if not %errorlevel%==0 goto :configure

:havemsvc
set "CC=cl"
set "CXX=cl"
echo [build] toolchain: MSVC

:configure
cmake --preset default || goto :err
cmake --build --preset default || goto :err
echo [build] built %~dp0bin\target.exe
popd & endlocal & exit /b 0

:err
echo [build] FAILED
popd & endlocal & exit /b 1
