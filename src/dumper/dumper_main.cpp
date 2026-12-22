// dumper_main.cpp — standalone offset dumper
// Usage: run while Warzone is open (in-game, in a match).
// Outputs offsets.ini in the same directory.

#ifdef _WIN32

#include "autodump.h"
#include <cstdio>
#include <cstdlib>
#include <Windows.h>
#include <TlHelp32.h>

static uint32_t find_process(const wchar_t* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(snap, &pe)) { CloseHandle(snap); return 0; }
    do {
        if (_wcsicmp(pe.szExeFile, name) == 0) {
            CloseHandle(snap);
            return pe.th32ProcessID;
        }
    } while (Process32NextW(snap, &pe));
    CloseHandle(snap);
    return 0;
}

int main() {
    SetConsoleOutputCP(CP_UTF8);

    printf("============================================\n");
    printf("  Warzone ESP — Auto Offset Dumper\n");
    printf("============================================\n\n");

    // find cod.exe
    printf("[*] Procurando cod.exe...\n");
    uint32_t pid = find_process(L"cod.exe");
    if (!pid) {
        printf("[ERRO] cod.exe nao encontrado!\n");
        printf("       Abra o Warzone e entre numa partida antes de rodar o dumper.\n");
        printf("\nPressione Enter para sair...");
        getchar();
        return 1;
    }
    printf("[OK] cod.exe PID = %u\n\n", pid);

    // run autodump
    printf("[*] Iniciando scan automatico... isso pode levar 1-2 minutos.\n");
    printf("[*] NAO feche o jogo durante o scan.\n\n");

    auto result = run_autodump(pid);

    printf("\n============================================\n");
    printf("  RESULTADOS\n");
    printf("============================================\n\n");

    if (!result.success) {
        printf("[ERRO] Nenhum offset encontrado.\n");
        if (!result.warnings.empty())
            printf("%s\n", result.warnings.c_str());
        printf("\nPossveis causas:\n");
        printf("  - O driver DriversCloud nao esta carregado (rode setup.bat primeiro)\n");
        printf("  - Voce nao esta dentro de uma partida (precisa estar in-game)\n");
        printf("  - O anti-cheat bloqueou o driver\n");
        printf("\nPressione Enter para sair...");
        getchar();
        return 1;
    }

    printf("Modulo: cod.exe base=0x%llX size=0x%X\n\n",
        (unsigned long long)result.module_base, result.module_size);

    printf("--- Offsets globais ---\n");
    for (auto& g : result.globals) {
        printf("  %-20s = 0x%-10llX  (confianca: %d%%)\n",
            g.name.c_str(), (unsigned long long)g.value, g.confidence);
    }

    printf("\n--- Campos da entidade ---\n");
    for (auto& f : result.entity_fields) {
        printf("  %-20s = 0x%-10X  (confianca: %d%%)\n",
            f.name.c_str(), f.offset, f.confidence);
    }

    if (!result.decrypt_hint.empty()) {
        printf("\n--- Entity decrypt ---\n");
        printf("  %s\n", result.decrypt_hint.c_str());
        if (!result.decrypt_code.empty()) {
            printf("\n  Codigo gerado:\n");
            printf("  %s\n", result.decrypt_code.c_str());
        }
    }

    if (!result.warnings.empty()) {
        printf("\n--- Avisos ---\n%s\n", result.warnings.c_str());
    }

    // write offsets.ini
    char ini_path[MAX_PATH];
    GetModuleFileNameA(NULL, ini_path, MAX_PATH);
    // replace exe name with offsets.ini
    char* last_slash = strrchr(ini_path, '\\');
    if (last_slash) strcpy(last_slash + 1, "offsets.ini");
    else strcpy(ini_path, "offsets.ini");

    if (write_offsets_ini(result, ini_path)) {
        printf("\n[OK] offsets.ini salvo em: %s\n", ini_path);
    } else {
        printf("\n[ERRO] Falha ao salvar offsets.ini\n");
    }

    // summary
    printf("\n============================================\n");
    printf("  O QUE FAZER AGORA\n");
    printf("============================================\n\n");

    int missing = 0;
    bool has_refdef = false, has_entity = false;
    for (auto& g : result.globals) {
        if (g.name == "refdef") has_refdef = true;
        if (g.name == "entity_array") has_entity = true;
    }

    if (!has_refdef) {
        printf("  [!] refdef NAO encontrado — o ESP nao vai mostrar nada.\n");
        printf("      Voce precisa achar manualmente com Cheat Engine.\n");
        missing++;
    }
    if (!has_entity) {
        printf("  [!] entity_array NAO encontrado — sem jogadores na tela.\n");
        missing++;
    }
    if (result.decrypt_hint.find("NAO") != std::string::npos) {
        printf("  [!] Entity decrypt NAO extraido — precisa de reversao manual.\n");
        printf("      Veja QUICKSTART.md secao 3.6 para instrucoes.\n");
        missing++;
    }

    if (missing == 0) {
        printf("  Tudo encontrado! Revise o offsets.ini gerado e rode:\n");
        printf("    warzone_esp.exe\n");
    } else {
        printf("\n  %d item(ns) precisam de atencao. Edite offsets.ini e preencha\n", missing);
        printf("  os valores faltando antes de rodar warzone_esp.exe.\n");
    }

    printf("\nPressione Enter para sair...");
    getchar();
    return 0;
}

#else
int main() { return 0; }
#endif
