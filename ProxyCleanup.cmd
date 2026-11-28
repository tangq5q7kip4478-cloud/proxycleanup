@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set "SCRIPT=%~dp0ProxyCleanup.ps1"
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass"

:menu
cls
echo ===============================================
echo         ProxyCleanup  代理痕迹清理
echo ===============================================
echo   1  体检（只看，不改任何东西）
echo   2  标准清理（关系统代理、删环境变量、刷 DNS）
echo   3  深度清理（再加 WinHTTP / 残留进程 / TUN / 防火墙规则）
echo   4  还原上一次清理前的代理设置
echo   5  安装「代理关闭后自动清理」（登录后常驻；无管理员权限时自动用启动项）
echo   6  卸载自动清理
echo   7  查看自动清理状态
echo   0  退出
echo ===============================================
choice /c 12345670 /n /m "请选择: "
if errorlevel 8 goto :end
if errorlevel 7 goto :status
if errorlevel 6 goto :unwatch
if errorlevel 5 goto :watch
if errorlevel 4 goto :restore
if errorlevel 3 goto :deep
if errorlevel 2 goto :clean
if errorlevel 1 goto :scan

:scan
%PS% -File "%SCRIPT%"
goto :done

:clean
%PS% -File "%SCRIPT%" -Clean
goto :done

:deep
%PS% -File "%SCRIPT%" -Clean -Deep
goto :done

:restore
%PS% -File "%SCRIPT%" -Restore
goto :done

:watch
%PS% -File "%~dp0Install-Watcher.ps1" -StartNow
goto :done

:unwatch
%PS% -File "%~dp0Install-Watcher.ps1" -Uninstall
goto :done

:status
%PS% -File "%~dp0Install-Watcher.ps1" -Status
goto :done

:done
echo.
pause
goto :menu

:end
endlocal
exit /b 0
