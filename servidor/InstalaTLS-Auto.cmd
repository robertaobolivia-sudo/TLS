@echo off
rem =====================================================================
rem  InstalaTLS em massa - lancador
rem  Copie esta pasta (InstalaTLS-Auto.cmd + TLS-Massa.ps1) para o servidor:
rem      \\SERVIDOR\sistemas\checksup\TLS\
rem  e chame no checkout.bat de cada PDV, ANTES de abrir o checkout.exe:
rem      call F:\checksup\TLS\InstalaTLS-Auto.cmd
rem  Roda sem perguntas. Ja instalado = sai em poucos segundos.
rem  Resultado: tabela pdvtlsstt, C:\checkout\InstalaTLS.status e .log
rem =====================================================================
setlocal
set "ORIGEM=%~dp0"
set "DEST=C:\checkout\InstalaTLS"

if not exist "%ORIGEM%TLS-Massa.ps1" goto fim
if not exist "C:\checkout\CliSiTef32I.dll" goto fim

rem Executa uma copia local (nao depende da rede durante o teste).
if not exist "%DEST%" mkdir "%DEST%"
copy /y "%ORIGEM%TLS-Massa.ps1" "%DEST%\TLS-Massa.ps1" >nul || goto fim

rem PowerShell 32-bit (a CliSiTef e 32-bit).
set "PS=%SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS%" set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"

set "CKINI="
if exist "%ORIGEM%..\Checksup.ini" set "CKINI=-ChecksupIni "%ORIGEM%..\Checksup.ini""

"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%DEST%\TLS-Massa.ps1" -Auto %CKINI%
echo InstalaTLS: codigo %ERRORLEVEL% (0 ok, 2 sem token, 3 adiado, 4 falha revertida)

:fim
endlocal
