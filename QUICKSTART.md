# Guia Rápido — Warzone ESP

## O que você precisa

- **Windows 10 ou 11** (64-bit)
- **Visual Studio 2022** — baixe grátis em https://visualstudio.microsoft.com/
  - Na instalação, marque **"Desktop development with C++"**
- **DriversCloud_amd64.sys** — arquivo do driver (peça para quem te enviou este projeto)
- **Warzone instalado e atualizado**

---

## Passo 1 — Preparar

1. Extraia esta pasta em algum lugar, tipo `C:\warzone-esp\`
2. Coloque o arquivo `DriversCloud_amd64.sys` dentro da pasta (junto do `setup.bat`)

---

## Passo 2 — Instalar Visual Studio

Se já tem o Visual Studio 2022 com C++, pule este passo.

1. Baixe o Visual Studio 2022 Community (grátis): https://visualstudio.microsoft.com/
2. No instalador, marque **"Desktop development with C++"**
3. Instale (demora uns 10-15 min)

---

## Passo 3 — Compilar

1. No menu Iniciar, procure por **"Developer Command Prompt for VS 2022"**
2. Clique direito → **Executar como administrador**
3. Digite:
   ```
   cd C:\warzone-esp
   setup.bat
   ```
4. Espere compilar (1-2 minutos)

Se der erro sobre o driver, veja a seção **"Problemas"** no final.

---

## Passo 4 — Encontrar offsets (automático)

1. **Abra o Warzone** e entre numa partida (precisa estar in-game!)
2. **Minimize o jogo** (Alt+Tab)
3. No Developer Command Prompt, rode:
   ```
   build\Release\warzone_dumper.exe
   ```
4. Espere 1-2 minutos — ele vai escanear a memória do jogo
5. Quando terminar, ele mostra o que encontrou e salva `offsets.ini`

**Se o dumper encontrar tudo** → vá direto pro Passo 5!

**Se faltar alguma coisa** → o dumper te avisa o que falta. Nesse caso,
peça ajuda para quem te enviou o projeto (manda o print da tela do dumper).

---

## Passo 5 — Rodar o ESP

1. Esteja dentro de uma partida no Warzone
2. Rode:
   ```
   build\Release\warzone_esp.exe
   ```
3. O overlay aparece sobre o jogo com caixas nos jogadores

**Teclas:**
- **F7** = liga/desliga o ESP
- **F8** = fechar o ESP

---

## Passo 6 — Quando terminar

Rode `cleanup.bat` como administrador para remover o driver.

---

## Problemas

### "Falha ao iniciar o driver"

O Windows pode bloquear drivers vulneráveis. Solução:

1. Abra **Configurações** (Win + I)
2. Vá em **Privacidade & Segurança → Segurança do Windows**
3. Clique em **Segurança do dispositivo**
4. Clique em **Isolamento de núcleo**
5. **Desligue** "Integridade de memória"
6. **Reinicie o PC**
7. Tente novamente

### "cmake não encontrado"

Você não está no Developer Command Prompt. Procure ele no menu Iniciar:
"Developer Command Prompt for VS 2022" (não é o PowerShell normal!)

### "cod.exe não encontrado"

O Warzone precisa estar aberto. Abra o jogo, entre numa partida,
depois minimize e rode o dumper.

### "ESP abre mas não mostra jogadores"

- Precisa estar **dentro de uma partida** (não no lobby)
- O jogo precisa estar em **Fullscreen Borderless**
  (não Fullscreen Exclusive / Tela Cheia Exclusiva)
- Se o dumper não conseguiu extrair o decrypt, os jogadores não aparecem
  (mande o print da tela do dumper para quem te enviou o projeto)

### "Jogo fecha / crash"

- Algum offset pode estar errado
- O anti-cheat pode ter detectado o driver
- Rode `cleanup.bat` e reinicie o jogo
