@echo off
setlocal
cd /d "%~dp0"

if not exist "input\" (
    echo [!] Folder input\ not found.
    goto :err
)
git rev-parse --is-inside-work-tree >nul 2>&1 || (
    echo [!] This directory is not a git repo.
    goto :err
)
git remote get-url origin >nul 2>&1 || (
    echo [!] Remote origin is not configured ^(run: git remote add origin ^<url^>^).
    goto :err
)

for /f "delims=" %%B in ('git rev-parse --abbrev-ref HEAD 2^>nul') do set "CUR_BR=%%B"
if "%CUR_BR%"=="" set "CUR_BR=main"

git add -A -- input/ || goto :err
git diff --cached --quiet -- input/
if errorlevel 2 goto :err
if not errorlevel 1 (
    echo [*] No new changes in input/ folder.
    goto :end
)

echo [*] Committing ^& pushing input/ folder to origin/%CUR_BR%...
git commit -m "sync input combos" -- input/ || goto :err
git pull --rebase --autostash origin "%CUR_BR%" || (
    git rebase --abort >nul 2>&1
    goto :err
)
git push origin "%CUR_BR%" || goto :err
echo [OK] input/ folder pushed to origin/%CUR_BR%.
goto :end

:err
echo [!] Syncing input/ failed.
if "%~1"=="" pause
exit /b 1

:end
if "%~1"=="" pause
exit /b 0
