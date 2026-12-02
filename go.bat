@echo off
chcp 65001 >nul
title kuertov parser
cd /d D:\kuertov-backup

rem ==== НАСТРОЙКА: путь к локальному git-репозиторию ====
set GIT_REPO=C:\repos\kuertov-sub
set GIT_BRANCH=main

:menu
cls
echo ============================================
echo    kuertov parser — меню
echo ============================================
echo  1. Прогон + отправка на МосХаб
echo  2. Прогон без отправки (тест)
echo  3. GitHub-версия (commit в git, без МосХаба)
echo  4. Авторизация Telegram (QR)
echo  5. Выход
echo ============================================
set /p ch=Выбери пункт: 

if "%ch%"=="1" goto run1
if "%ch%"=="2" goto run2
if "%ch%"=="3" goto run3
if "%ch%"=="4" goto run4
if "%ch%"=="5" exit /b
goto menu

:run1
python cli.py run
goto done

:run2
python cli.py run --no-push
goto done

:run3
python github_run.py --git-repo "%GIT_REPO%" --git-branch %GIT_BRANCH%
goto done

:run4
python auth_qr.py
goto done

:done
echo.
pause
goto menu