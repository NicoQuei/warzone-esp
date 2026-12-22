@echo off
:: ============================================================
:: setup.bat — Carrega o DriversCloud_amd64.sys e builda o ESP
:: Rodar como ADMINISTRADOR
:: ============================================================

echo ===================================
echo   Warzone ESP - Setup
echo ===================================
echo.

:: --- Verificar admin ---
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERRO] Rode este script como ADMINISTRADOR.
    echo Clique direito no arquivo ^> Executar como administrador
    pause
    exit /b 1
)

:: --- Carregar DriversCloud ---
echo [1/3] Carregando driver DriversCloud_amd64.sys ...

:: Verifica se o .sys esta na mesma pasta
if not exist "%~dp0DriversCloud_amd64.sys" (
    echo [ERRO] Coloque o arquivo DriversCloud_amd64.sys nesta pasta:
    echo        %~dp0
    echo.
    echo Voce pode baixar de: https://www.loldrivers.io/drivers/b3f7c8d2-4a19-4e5b-9d6c-2f8e1a3b7c04/
    pause
    exit /b 1
)

:: Parar servico existente se houver
sc stop DriversCloudSvc >nul 2>&1
sc delete DriversCloudSvc >nul 2>&1
timeout /t 1 >nul

:: Criar e iniciar o servico
sc create DriversCloudSvc type= kernel binPath= "%~dp0DriversCloud_amd64.sys"
if %errorlevel% neq 0 (
    echo [ERRO] Falha ao criar servico. Secure Boot/HVCI pode estar bloqueando.
    echo Veja o QUICKSTART.md para solucoes.
    pause
    exit /b 1
)

sc start DriversCloudSvc
if %errorlevel% neq 0 (
    echo [ERRO] Falha ao iniciar o driver.
    echo Possivel causa: Microsoft Vulnerable Driver Blocklist
    echo Veja o QUICKSTART.md para solucoes.
    sc delete DriversCloudSvc >nul 2>&1
    pause
    exit /b 1
)

echo [OK] Driver carregado com sucesso.
echo.

:: --- Build ---
echo [2/3] Buildando o ESP ...

where cmake >nul 2>&1
if %errorlevel% neq 0 (
    echo [AVISO] cmake nao encontrado no PATH.
    echo Instale o Visual Studio 2022 com "Desktop development with C++"
    echo e abra este script pelo "Developer Command Prompt for VS 2022".
    echo.
    echo Se ja tem o VS instalado, abra o Developer Command Prompt e rode:
    echo   cd "%~dp0"
    echo   cmake -S . -B build -A x64 -DREADER_BACKEND=DRIVERSCLOUD
    echo   cmake --build build --config Release
    pause
    exit /b 1
)

cmake -S "%~dp0" -B "%~dp0build" -A x64 -DREADER_BACKEND=DRIVERSCLOUD
if %errorlevel% neq 0 (
    echo [ERRO] cmake configure falhou.
    pause
    exit /b 1
)

cmake --build "%~dp0build" --config Release
if %errorlevel% neq 0 (
    echo [ERRO] Build falhou.
    pause
    exit /b 1
)

echo [OK] Build concluido: build\Release\warzone_esp.exe
echo.

:: --- Verificar offsets ---
echo [3/3] Verificando offsets.ini ...

if not exist "%~dp0build\Release\offsets.ini" (
    if exist "%~dp0offsets.ini" (
        copy "%~dp0offsets.ini" "%~dp0build\Release\offsets.ini" >nul
        echo [OK] offsets.ini copiado para build\Release\
    ) else (
        copy "%~dp0offsets.ini.template" "%~dp0build\Release\offsets.ini" >nul
        echo [AVISO] offsets.ini nao encontrado. Template copiado.
        echo         EDITE build\Release\offsets.ini antes de rodar!
        echo         Siga o QUICKSTART.md para preencher os offsets.
    )
)

echo.
echo ===================================
echo   Setup completo!
echo ===================================
echo.
echo Proximos passos:
echo   1. Preencha offsets.ini (siga QUICKSTART.md)
echo   2. Abra o Warzone e entre numa partida
echo   3. Rode build\Release\warzone_esp.exe
echo.
echo Hotkeys: F7 = toggle ESP, F8 = sair
echo.
pause
