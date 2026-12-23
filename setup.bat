@echo off
:: ============================================================
:: setup.bat — Carrega driver, builda, e acha offsets automatico
:: Rodar como ADMINISTRADOR no Developer Command Prompt do VS
:: ============================================================

echo ===================================
echo   Warzone ESP - Setup Automatico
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

:: --- Carregar Intel NAL driver ---
echo [1/4] Carregando driver iqvw64e.sys ...

if not exist "%~dp0iqvw64e.sys" (
    echo [ERRO] Coloque o arquivo iqvw64e.sys nesta pasta:
    echo        %~dp0
    echo.
    echo Onde conseguir: procure "iqvw64e.sys" no Google ou em repositorios
    echo conhecidos. SHA256 esperado:
    echo   4429f32db1cc70567919d7d47b844a91cf1329a6cd116f582305f3b7b60cd60b
    pause
    exit /b 1
)

sc stop IntelNalSvc >nul 2>&1
sc delete IntelNalSvc >nul 2>&1
timeout /t 1 >nul

sc create IntelNalSvc type= kernel binPath= "%~dp0iqvw64e.sys"
if %errorlevel% neq 0 (
    echo [ERRO] Falha ao criar servico.
    echo Tente desativar Memory Integrity:
    echo   Configuracoes ^> Seguranca do Windows ^> Seguranca do dispositivo
    echo   ^> Isolamento de nucleo ^> Integridade de memoria ^> Desligar
    echo   (reinicie o PC depois)
    pause
    exit /b 1
)

sc start IntelNalSvc
if %errorlevel% neq 0 (
    echo [ERRO] Falha ao iniciar o driver.
    echo O driver pode estar na blocklist da Microsoft.
    echo Tente desativar Memory Integrity (veja acima).
    sc delete IntelNalSvc >nul 2>&1
    pause
    exit /b 1
)

echo [OK] Driver carregado.
echo.

:: --- Build ---
echo [2/4] Compilando...

where cmake >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERRO] cmake nao encontrado.
    echo.
    echo COMO RESOLVER:
    echo   1. Instale o Visual Studio 2022
    echo      (escolha "Desktop development with C++")
    echo   2. Abra o "Developer Command Prompt for VS 2022"
    echo      (pesquisar no menu Iniciar)
    echo   3. Rode:  cd "%~dp0"
    echo   4. Rode:  setup.bat
    pause
    exit /b 1
)

cmake -S "%~dp0" -B "%~dp0build" -A x64 -DREADER_BACKEND=INTEL_NAL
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

echo [OK] Build concluido.
echo     ESP:    build\Release\warzone_esp.exe
echo     Dumper: build\Release\warzone_dumper.exe
echo.

:: --- Auto-dump offsets ---
echo [3/4] Procurando offsets automaticamente...
echo.

:: Check if game is running
tasklist /FI "IMAGENAME eq cod.exe" 2>NUL | find /I /N "cod.exe" >NUL
if %errorlevel% neq 0 (
    echo [AVISO] cod.exe nao esta rodando.
    echo.
    echo Para o dumper funcionar:
    echo   1. Abra o Warzone
    echo   2. Entre numa partida
    echo   3. Minimize (Alt+Tab)
    echo   4. Rode: build\Release\warzone_dumper.exe
    echo.
    echo O dumper vai gerar o offsets.ini automaticamente.
    echo Depois eh so rodar warzone_esp.exe!
    echo.
    goto :skip_dump
)

"%~dp0build\Release\warzone_dumper.exe"
echo.

if exist "%~dp0build\Release\offsets.ini" (
    echo [OK] offsets.ini gerado pelo dumper.
) else (
    echo [AVISO] offsets.ini nao foi gerado. Rode o dumper manualmente.
)

:skip_dump

:: --- Instrucoes finais ---
echo.
echo [4/4] Pronto!
echo.
echo ===================================
echo   COMO USAR
echo ===================================
echo.
echo   1. Abra o Warzone e entre numa partida
echo   2. Se ainda nao rodou o dumper:
echo      Rode: build\Release\warzone_dumper.exe
echo   3. Depois rode: build\Release\warzone_esp.exe
echo.
echo   F7 = liga/desliga ESP
echo   F8 = sair
echo.
echo   Para remover o driver: cleanup.bat (como admin)
echo.
pause
