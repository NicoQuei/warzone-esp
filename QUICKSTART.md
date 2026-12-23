# TUTORIAL COMPLETO — Warzone ESP (Steam)

Leia TUDO antes de fazer. Cada passo tem que ser na ordem.

---

## ANTES DE TUDO — O que voce precisa ter

- Windows 10 ou 11 (64 bits)
- Warzone instalado e atualizado (pela **Steam**)
- Internet (pra baixar o que precisa)

---

## PASSO 1 — Baixar o projeto

1. Acesse: https://github.com/NicoQuei/warzone-esp
2. Mude pra branch **steam** (clique em "main" no canto superior esquerdo e selecione "steam")
3. Clique no botao verde **"Code"**
4. Clique em **"Download ZIP"**
5. Vai baixar um arquivo chamado `warzone-esp-steam.zip`
5. Clique com botao direito no ZIP → **"Extrair tudo"**
6. Escolha extrair em `C:\warzone-esp\`
   - Se nao conseguir em C:\, pode ser na area de trabalho
   - O importante eh saber onde ta a pasta

**Resultado:** voce tem uma pasta com varios arquivos dentro, incluindo `setup.bat`, `CMakeLists.txt`, pasta `src`, etc.

---

## PASSO 2 — Conseguir o driver (iqvw64e.sys)

O ESP precisa de um driver especial pra ler a memoria do jogo. Usamos o **iqvw64e.sys** — um driver de diagnostico de rede da Intel que tem uma vulnerabilidade conhecida (CVE-2015-2291).

**SHA256 de versoes conhecidas (qualquer uma serve):**
```
4429f32db1cc70567919d7d47b844a91cf1329a6cd116f582305f3b7b60cd60b  (v1.03.0.7)
2d2c7ee9547738a8a676ab785c151e8b48ed40fe7cf6174650814c7f5f58513b  (v1.03.0.6)
1f8168036d636aad1680dd0f577ef9532dbb2dad3591d63e752b0ba3ee6fd501  (v1.3.2.16)
37c637a74bf20d7630281581a8fae124200920df11ad7cd68c14c26cc12c5ec9  (v1.3.2.17)
```

### Como conseguir o arquivo:

1. Procure no Google: `iqvw64e.sys download` ou `Intel Network Adapter Diagnostic Driver iqvw64e`
2. Repositorios conhecidos que tem o arquivo:
   - Projetos no GitHub que usam esse driver (como kdmapper) frequentemente incluem o .sys
   - Sites de colecao de drivers vulneraveis
3. Baixe o arquivo `iqvw64e.sys`

### Como verificar se eh o arquivo certo:

1. Abra o **PowerShell** (pesquise "PowerShell" no menu Iniciar)
2. Digite:
```
Get-FileHash "CAMINHO\DO\ARQUIVO\iqvw64e.sys" -Algorithm SHA256
```
3. O hash tem que ser um dos listados acima (no PASSO 2)

### Colocar o arquivo no lugar certo:

1. **Copie** o arquivo `iqvw64e.sys` pra dentro da pasta do projeto
   (a mesma pasta onde esta o `setup.bat`, tipo `C:\warzone-esp\`)

**Como conferir:** abra a pasta `C:\warzone-esp\` e voce deve ver `setup.bat` E `iqvw64e.sys` juntos na mesma pasta.

---

## PASSO 3 — Instalar Visual Studio 2022

**Se voce ja tem o Visual Studio 2022 com C++ instalado, pule pro Passo 4.**

1. Acesse: https://visualstudio.microsoft.com/pt-br/downloads/
2. Baixe o **Visual Studio 2022 Community** (eh gratis, o botao eh "Download Gratuito")
3. Abra o instalador que baixou
4. Na tela que aparece, MARQUE a opcao:
   **"Desenvolvimento para desktop com C++"**
   (eh uma caixa grande com esse nome, tem um icone azul)
5. Clique em **Instalar**
6. Espere instalar (demora uns 10-20 minutos dependendo da internet)
7. Quando terminar, pode fechar o instalador

**Resultado:** voce agora tem as ferramentas pra compilar o projeto.

---

## PASSO 4 — Desligar Integridade de Memoria (OBRIGATORIO)

**SEM ISSO O DRIVER NAO CARREGA. Faca antes de compilar.**

1. Aperte **Win + I** (abre Configuracoes do Windows)
2. Clique em **Privacidade e Seguranca** (no menu da esquerda)
3. Clique em **Seguranca do Windows**
4. Clique em **Seguranca do dispositivo**
5. Clique em **Detalhes do Isolamento de nucleo**
6. DESLIGUE a opcao **"Integridade de memoria"**
   - Se ja estiver desligada, pule pro Passo 5
7. **REINICIE o computador**
8. Depois de reiniciar, va pro Passo 5

**Se nao achar:** no Windows 10, o caminho pode ser Configuracoes → Atualizacao e Seguranca → Seguranca do Windows → Seguranca do dispositivo.

---

## PASSO 5 — Compilar o projeto

Aqui eh onde a maioria erra. PRESTE ATENCAO:

1. Clique no **Menu Iniciar** do Windows (canto inferior esquerdo)
2. Digite: **Developer Command Prompt**
3. Vai aparecer: **"Developer Command Prompt for VS 2022"**
   - NAO eh o PowerShell normal!
   - NAO eh o Prompt de Comando normal!
   - Tem que ser o DEVELOPER Command Prompt
4. Clique com o botao DIREITO nele → **"Executar como administrador"**
5. Vai abrir uma janela preta de terminal
6. Digite esses comandos (um por vez, apertando Enter depois de cada):

```
cd C:\warzone-esp
```

(se voce extraiu em outro lugar, troque o caminho)

```
setup.bat
```

7. Espere compilar. Vai aparecer varias linhas passando.
   - Se tudo der certo, vai dizer algo como "Build succeeded"
   - Demora 1-3 minutos

**Se der erro "cmake nao encontrado":** voce nao abriu o Developer Command Prompt certo. Fecha e abre de novo, procurando "Developer Command Prompt for VS 2022" no menu Iniciar.

**Se der erro sobre o driver / "falha ao iniciar servico":** voce nao fez o Passo 4 (desligar integridade de memoria) ou nao reiniciou o PC depois.

**Resultado:** dentro da pasta vai ter `build\Release\warzone_esp.exe`

---

## PASSO 6 — Abrir o Warzone

1. Abra o Warzone pela Steam normalmente
2. ENTRE NUMA PARTIDA (nao fique so no lobby — tem que estar em jogo)
3. Va nas configuracoes de video do Warzone:
   - **Modo de tela:** coloque **"Janela sem Bordas"** (Fullscreen Borderless)
   - Se estiver em "Tela Cheia Exclusiva" o overlay nao vai aparecer por cima
4. Minimize o jogo com **Alt+Tab**

---

## PASSO 7 — Rodar o ESP

1. No mesmo Developer Command Prompt (ou abra outro como admin):

```
cd C:\warzone-esp
build\Release\warzone_esp.exe
```

2. Vai abrir uma janela de debug (preta) mostrando informacoes
   - Se aparecer `[OK]` em varias linhas = ta funcionando
   - Se aparecer `[FAIL]` = algum problema (veja la embaixo)
3. Volte pro jogo (Alt+Tab de volta pro Warzone)
4. Voce deve ver caixas vermelhas em volta dos jogadores inimigos

**Teclas:**
- **F7** = liga/desliga o ESP (se quiser esconder temporariamente)
- **F8** = fechar o ESP completamente

---

## PASSO 8 — Quando terminar de jogar

1. Feche o ESP (F8 ou feche a janela)
2. No Developer Command Prompt como admin, rode:

```
cd C:\warzone-esp
cleanup.bat
```

Isso remove o driver. Importante fazer isso depois de jogar.

---

## PROBLEMAS COMUNS

### "Nao acontece nada / nao vejo caixas nos jogadores"
- Voce esta DENTRO de uma partida? (nao no lobby)
- O jogo esta em **Janela sem Bordas**? (nao Tela Cheia Exclusiva)
- Olhe a janela preta de debug — se tiver `[FAIL]` em alguma linha, tire um print e mande pro cara que te deu o projeto

### "cod.exe nao encontrado"
- O Warzone precisa estar aberto quando voce rodar o ESP
- Abra o jogo primeiro, entre na partida, depois rode o ESP

### "O jogo fechou / crashou"
- Feche tudo
- Rode `cleanup.bat` como admin
- Reinicie o computador
- Tente de novo

### "O ESP abre mas os dados tao errados / posicao errada"
- Os offsets podem ter mudado com uma atualizacao
- Tire um print da janela de debug e mande pro cara que te deu o projeto
- O arquivo `wz_debug.log` que fica na pasta do .exe tem todas as infos

### "Cannot open \\.\Nal"
- O driver nao esta carregado. Rode `setup.bat` como administrador.
- Se ja rodou e deu erro, faca o Passo 4 (Desligar Integridade de Memoria) e reinicie o PC.

---

## IMPORTANTE

- Sempre rode como **Administrador**
- Sempre esteja **dentro de uma partida** (nao no lobby)
- O jogo tem que estar em **Janela sem Bordas**
- Depois de jogar, SEMPRE rode **cleanup.bat**
- Se der qualquer erro, mande o arquivo **wz_debug.log** e um print da tela de debug
