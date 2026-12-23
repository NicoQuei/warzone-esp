cmake_minimum_required(VERSION 3.20)
project(warzone_esp CXX ASM_MASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
    message(FATAL_ERROR "This project targets Windows only (x64, MSVC).")
endif()
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "This project is x64 only. Configure with -A x64.")
endif()

if(MSVC)
    add_compile_options($<$<COMPILE_LANGUAGE:CXX>:/W4> $<$<COMPILE_LANGUAGE:CXX>:/permissive-> $<$<COMPILE_LANGUAGE:CXX>:/Zc:__cplusplus> $<$<COMPILE_LANGUAGE:CXX>:/utf-8> $<$<COMPILE_LANGUAGE:CXX>:/EHsc> $<$<COMPILE_LANGUAGE:CXX>:/GR-> $<$<COMPILE_LANGUAGE:CXX>:/GS->)
    add_compile_definitions(
        _UNICODE UNICODE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
    )
endif()

# Reader backend: choose ONE of four via -DREADER_BACKEND=...
#   RPM           — ReadProcessMemory / direct syscall (dev only)
#   DRIVER        — custom mapped kernel driver IOCTL
#   INTEL_NAL     — Intel iqvw64e.sys MemCopy + page-table walk (recommended)
#   DRIVERSCLOUD  — DriversCloud_amd64.sys physmem + page-table walk (legacy)
set(READER_BACKEND "INTEL_NAL" CACHE STRING "Memory reader backend")

if(READER_BACKEND STREQUAL "INTEL_NAL")
    set(READER_SRC
        src/memory/reader_intel.cpp
        src/driver/intel_nal.cpp
    )
elseif(READER_BACKEND STREQUAL "DRIVERSCLOUD")
    set(READER_SRC
        src/memory/reader_driverscloud.cpp
        src/driver/driverscloud.cpp
        src/driver/lstar_stub.asm
    )
elseif(READER_BACKEND STREQUAL "DRIVER")
    set(READER_SRC
        src/memory/reader_driver.cpp
        src/driver/driverscloud.cpp
        src/driver/lstar_stub.asm
    )
else()
    set(READER_SRC src/memory/reader.cpp)
endif()

add_executable(warzone_esp WIN32
    src/main.cpp
    src/config/offsets_ini.cpp
    src/memory/process.cpp
    ${READER_SRC}
    src/game/game.cpp
    src/game/decrypt.cpp
    src/render/overlay.cpp
    src/render/drawing.cpp
    src/features/esp.cpp
    src/features/radar.cpp
    src/features/crosshair.cpp
    src/stealth/patternscan.cpp
    src/stealth/syscall_stub.asm
)

target_include_directories(warzone_esp PRIVATE src)

target_link_libraries(warzone_esp PRIVATE
    d3d11
    dxgi
    d2d1
    dcomp
    dwrite
    user32
    gdi32
    ole32
    shlwapi
    advapi32
    psapi
)

# Strip debug info and symbols from the Release build.
if(MSVC)
    set_target_properties(warzone_esp PROPERTIES
        LINK_FLAGS_RELEASE "/DEBUG:NONE /PDBALTPATH:none"
    )
endif()

# --- Auto offset dumper ---
add_executable(warzone_dumper
    src/dumper/dumper_main.cpp
    src/dumper/autodump.cpp
    src/driver/intel_nal.cpp
)
target_include_directories(warzone_dumper PRIVATE src)
target_link_libraries(warzone_dumper PRIVATE
    advapi32
    psapi
    user32
)
if(MSVC)
    set_target_properties(warzone_dumper PROPERTIES
        LINK_FLAGS_RELEASE "/DEBUG:NONE /PDBALTPATH:none"
    )
endif()
