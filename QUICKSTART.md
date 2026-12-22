# Guia Rápido — Warzone ESP

## O que você precisa

- **Windows 10 ou 11** (64-bit)
- **Visual Studio 2022** com o workload "Desktop development with C++"
  (pra compilar o código)
- **Cheat Engine 7.5+** (pra descobrir os offsets — download: https://cheatengine.org)
- **DriversCloud_amd64.sys** — o driver que faz o bypass funcionar
- **Warzone instalado** e atualizado

---

## Passo 1 — Preparar o driver

1. Coloque o arquivo `DriversCloud_amd64.sys` na pasta raiz deste projeto
   (a mesma pasta onde está este arquivo `QUICKSTART.md`)

2. Se você não tem o driver:
   - Ele é um driver legítimo da CYBELSOFT (empresa de diagnóstico de hardware)
   - SHA256: `2bc72d11fa0beda25dc1dbc372967db49bd3c3a3903913f0877bff6792724dfe`

---

## Passo 2 — Compilar e instalar

1. Abra o **Developer Command Prompt for VS 2022** como **Administrador**
   (Iniciar → pesquisar "Developer Command Prompt" → botão direito → Executar como administrador)

2. Navegue até a pasta do projeto:
   ```
   cd C:\caminho\para\warzone-esp
   ```

3. Rode o setup:
   ```
   setup.bat
   ```
   Ele vai: carregar o driver, compilar o ESP, e preparar tudo.

**Se o driver não carregar**, veja a seção "Problemas comuns" no final.

---

## Passo 3 — Encontrar os offsets

**Isso é a parte mais importante.** Sem os offsets corretos, o ESP não funciona.

Os offsets mudam a cada atualização do Warzone. Você precisa encontrá-los
toda vez que o jogo atualiza.

### 3.1 — Abrir o Warzone

1. Abra o Warzone normalmente
2. Entre numa partida (precisa estar in-game, não só no lobby)
3. Minimize o jogo (Alt+Tab)

### 3.2 — Abrir o Cheat Engine

1. Abra o Cheat Engine
2. Clique no ícone do computador (canto superior esquerdo) → selecione `cod.exe`
3. Anote o **module base** que aparece (algo tipo `7FF600000000`)

### 3.3 — Encontrar o refdef (câmera / view matrix)

O refdef contém a matrix de projeção da câmera. Sem ele, o ESP não sabe
onde desenhar as caixas.

**Método:**
1. No Cheat Engine, vá em **Memory View → Tools → Find Out What Accesses This Address**
2. Mas primeiro, precisamos achar o endereço da view matrix:
   - Volte ao jogo e olhe para uma direção qualquer
   - No CE, busque por **valor float** com seu FOV (geralmente entre 60.0 e 120.0)
   - Mude o FOV nas configurações do jogo e filtre
   - O endereço que muda junto é parte do refdef

3. Quando encontrar um endereço que muda com o FOV:
   - Olhe os bytes ao redor (200+ bytes atrás e pra frente)
   - Procure por uma sequência de 16 floats consecutivos que mudam quando
     você rotaciona a câmera → essa é a **view-projection matrix** (4x4)
   - O início dessa matrix é o `view_proj` offset dentro do refdef

4. Para achar o **refdef global pointer**:
   - No endereço do refdef, faça "Find Out What Accesses This Address"
   - Vai aparecer uma instrução tipo: `mov rax, [XXXXXXXX]`
   - O `XXXXXXXX` é o endereço global do refdef pointer
   - Subtraia o module base: `offset = XXXXXXXX - module_base`
   - Esse é o valor pra `refdef` no offsets.ini

**Dica:** Também copie a instrução inteira como pattern. Exemplo:
```
48 8B 05 XX XX XX XX 48 85 C0 74
```
(substituindo os bytes desconhecidos do displacement por `??`)

Coloque no offsets.ini como:
```ini
refdef = -1
pat_refdef = "48 8B 05 ?? ?? ?? ?? 48 85 C0 74"
pat_refdef_disp = 3
pat_refdef_isize = 7
```

### 3.4 — Encontrar o entity array (lista de jogadores)

**Método:**
1. No jogo, olhe pra um inimigo. Sua posição é um float X/Y/Z.
2. Busque por **float desconhecido** → mova → filtre por "Changed Value"
3. Quando achar a posição de um jogador, veja a **estrutura** ao redor:
   - `health` (int, 0-100 ou 0-150 com armor)
   - `team` (int pequeno)
   - `alive` flag
   - `position` (3 floats: X, Y, Z)
   - `name` (string ASCII, 16-32 chars)

4. Ache o **array base**: suba na cadeia de ponteiros (Pointer Scan)
   até chegar num endereço global dentro do módulo cod.exe

5. **ATENÇÃO: IW Engine encrypta o ponteiro do entity array.**
   O valor bruto que você lê no endereço global NÃO é o endereço real.
   Precisa ser descriptografado. A função de decrypt muda a cada build.
   Veja a seção 3.6.

### 3.5 — Encontrar os offsets dentro das structs

Dentro de cada entidade, encontre os offsets de:

| Campo | Tipo | Como encontrar |
|-------|------|---------------|
| `entity_valid` | int32 | Flag que indica se o slot está em uso (geralmente 1) |
| `entity_alive` | int32 | 0 = morto, 1 = vivo |
| `entity_position` | 3× float | Coordenadas X, Y, Z do jogador |
| `entity_health` | int32 | Vida atual (0-150) |
| `entity_max_health` | int32 | Vida máxima |
| `entity_team` | int32 | Número do time |
| `entity_name` | char[32] | Nome do jogador (ASCII) |
| `entity_stance` | int32 | 0=de pé, 1=agachado, 2=deitado |

Coloque cada um no `offsets.ini`:
```ini
[entity]
entity_valid    = 0x...
entity_position = 0x...
entity_health   = 0x...
# etc
```

### 3.6 — Entity array decrypt (a parte mais difícil)

O IW Engine encripta o ponteiro global do entity array com operações
XOR/shift/rotate que mudam a cada build.

**Para reversar o decrypt:**
1. No Cheat Engine, coloque um **breakpoint de leitura** no endereço
   global do entity array
2. Ele vai parar numa função que faz algo tipo:
   ```
   mov rax, [global_ptr]
   xor rax, rcx
   ror rax, N
   xor rax, key
   ```
3. Copie essa sequência inteira de instruções
4. Abra `src/game/game.cpp`, procure pela função `decrypt_entity_array_ptr()`
5. Traduza as instruções assembly pra C++

**Exemplo (formato genérico, NÃO copie isso direto):**
```cpp
std::uintptr_t decrypt_entity_array_ptr(const Reader& r, std::uintptr_t encrypted) {
    // SUBSTITUA isso pela sequência real do seu build!
    uint64_t v = encrypted;
    v ^= some_key_1;
    v = _rotr64(v, some_shift);
    v ^= some_key_2;
    return v;
}
```

**Se não conseguir reversar o decrypt**, o ESP vai rodar mas não vai
mostrar nenhum jogador (a posição vai vir toda errada).

### 3.7 — Offsets de view (dentro do refdef)

| Campo | Offset | Tipo |
|-------|--------|------|
| `view_proj` | (achar manualmente) | float[16] — matrix 4×4 |
| `fov` | (perto do view_proj) | float |
| `width` | (perto) | int32 ou float |
| `height` | (perto) | int32 ou float |

---

## Passo 4 — Preencher o offsets.ini

1. Abra `build\Release\offsets.ini` num editor de texto
2. Preencha TODOS os valores que você encontrou
3. Salve

Exemplo parcial:
```ini
[build]
module_name = cod.exe
expected_module_size = 0x????????

[globals]
refdef = 0x1234567
entity_array = 0x2345678
local_client_index = 0x3456789
entity_max_count = 155

[entity]
entity_valid = 0x10
entity_position = 0x140
entity_health = 0x1A8
# ... etc
```

**Cada valor com `-1` ou que esteja faltando vai impedir o ESP de funcionar.**

---

## Passo 5 — Rodar

1. Esteja dentro de uma partida no Warzone
2. Rode `build\Release\warzone_esp.exe`
3. O overlay aparece sobre o jogo
4. **F7** = liga/desliga o ESP
5. **F8** = fecha o ESP

---

## Problemas comuns

### "Driver não carrega"

- **Secure Boot + HVCI**: Se o Windows bloquear o driver, você pode
  precisar desativar o Memory Integrity:
  `Configurações → Privacidade & Segurança → Segurança do Windows →
  Segurança do dispositivo → Isolamento de núcleo → Integridade de memória → Desligar`
  (requer reiniciar)

- **Microsoft Vulnerable Driver Blocklist**: Se o DriversCloud estiver
  na blocklist da Microsoft, ele não carrega. Verifique se a versão do
  driver é a correta (SHA256 acima).

### "ESP abre mas não mostra nenhum jogador"

- Offsets errados. Verifique TODOS os valores no offsets.ini.
- O decrypt do entity array está errado. Reveja a seção 3.6.
- Você não está in-game (precisa estar numa partida, não no lobby).

### "Jogo fecha / crash"

- Algum offset está apontando pro lugar errado e causando leitura inválida.
  Reveja os offsets.
- O anti-cheat detectou o driver. Nesse caso, remova-o rodando
  `cleanup.bat` como administrador.

### "Overlay não aparece"

- O jogo precisa estar em **Fullscreen Borderless** (não Fullscreen Exclusive).
- Verifique se o warzone_esp.exe está rodando (olhe no Task Manager).

---

## Desinstalar

Rode `cleanup.bat` como administrador para remover o driver.
Delete a pasta do projeto.

---

## Hotkeys

| Tecla | Ação |
|-------|------|
| F7 | Liga/desliga o ESP |
| F8 | Fecha o ESP |
