@echo off
:: Remove o driver Intel NAL do sistema.
:: Rodar como ADMINISTRADOR.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Rode como ADMINISTRADOR.
    pause
    exit /b 1
)

sc stop IntelNalSvc >nul 2>&1
sc delete IntelNalSvc >nul 2>&1
echo Driver removido.
pause
