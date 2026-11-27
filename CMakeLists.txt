cmake_minimum_required(VERSION 3.24)

project(DFDRecomp
    VERSION 0.2.0
    DESCRIPTION "Recompilador estatico x86 PE32 para Android ARM64"
    LANGUAGES C CXX ASM
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Opcoes de compilacao por plataforma e fase
option(DFD_BUILD_RECOMPILER "Compilar ferramenta recompiladora offline (PC: Linux/Windows x64)" ON)
option(DFD_BUILD_RUNTIME    "Compilar biblioteca de runtime (PC host / Android .so)" ON)
option(DFD_BUILD_TESTS      "Compilar testes unitarios e diferenciais" ON)
option(DFD_ENABLE_UNICORN   "Habilitar Unicorn Engine (fallback de runtime e testes diferenciais)" ON)
option(DFD_ENABLE_THINLTO   "Habilitar ThinLTO (-flto=thin) para inlining cross-shard no Android/Clang" OFF)
option(DFD_PGO_GENERATE     "Instrumentar build para coleta de PGO em hardware real (-fprofile-generate)" OFF)
set(DFD_PGO_USE "" CACHE FILEPATH "Caminho para arquivo .profdata mesclado para otimizacao PGO (-fprofile-use)")
option(DFD_ARM64_PINNED_ABI "Ativar ABI fixa ARM64 de 6 registradores (-ffixed-x23..x28, x19..x22 livres, x18 preservado) para shards gerados" OFF)
set(DFD_UNICORN_PREBUILT_LIB "" CACHE FILEPATH "Opcional: caminho para libunicorn.a/.so pre-compilada para acelerar build local")

if(ANDROID)
    # No Android compilamos apenas o runtime (.so), nao a ferramenta offline de PC
    set(DFD_BUILD_RECOMPILER OFF CACHE BOOL "" FORCE)
    set(DFD_BUILD_TESTS OFF CACHE BOOL "" FORCE)
endif()

# Flags de aviso e seguranca para C++20 multiplataforma (Linux GCC/Clang, Windows MSVC/Clang, Android NDK r28)
add_library(dfd_project_options INTERFACE)
target_compile_features(dfd_project_options INTERFACE cxx_std_20)
if(MSVC)
    target_compile_options(dfd_project_options INTERFACE /W4 /permissive- /utf-8)
    target_compile_definitions(dfd_project_options INTERFACE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(dfd_project_options INTERFACE -Wall -Wextra -Wpedantic)
endif()

# Dependencia: toml++ (sistema ou FetchContent automatico para Windows/ambientes limpos)
if(DFD_BUILD_RECOMPILER)
    find_path(TOMLPLUSPLUS_INCLUDE_DIR NAMES toml++/toml.hpp)
    if(TOMLPLUSPLUS_INCLUDE_DIR)
        message(STATUS "[DFDRecomp] toml++ encontrado no sistema: ${TOMLPLUSPLUS_INCLUDE_DIR}")
        add_library(dfd_tomlplusplus INTERFACE)
        target_include_directories(dfd_tomlplusplus INTERFACE "${TOMLPLUSPLUS_INCLUDE_DIR}")
    else()
        include(FetchContent)
        message(STATUS "[DFDRecomp] toml++ nao encontrado no sistema; baixando via FetchContent")
        FetchContent_Declare(
            tomlplusplus
            GIT_REPOSITORY https://github.com/marzer/tomlplusplus.git
            GIT_TAG v3.4.0
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(tomlplusplus)
        add_library(dfd_tomlplusplus INTERFACE)
        target_link_libraries(dfd_tomlplusplus INTERFACE tomlplusplus::tomlplusplus)
    endif()

    # Dependencia: Zydis (submodulo obrigatorio em third_party/zydis)
    if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/zydis/CMakeLists.txt")
        message(FATAL_ERROR "[DFDRecomp] Submodulo Zydis ausente! Execute: git submodule update --init --recursive")
    endif()
    set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
    set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(ZYDIS_BUILD_MAN OFF CACHE BOOL "" FORCE)
    set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
    set(ZYDIS_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
    set(ZYDIS_FEATURE_ENCODER OFF CACHE BOOL "" FORCE)
    set(ZYDIS_FEATURE_DECODER ON CACHE BOOL "" FORCE)
    set(ZYDIS_FEATURE_FORMATTER ON CACHE BOOL "" FORCE)
    add_subdirectory(third_party/zydis)
endif()

if(DFD_BUILD_RUNTIME)
    if(DFD_ENABLE_UNICORN)
        if(DFD_UNICORN_PREBUILT_LIB AND EXISTS "${DFD_UNICORN_PREBUILT_LIB}")
            message(STATUS "[DFDRecomp] Usando Unicorn pre-compilado: ${DFD_UNICORN_PREBUILT_LIB}")
            add_library(dfd_unicorn INTERFACE)
            target_include_directories(dfd_unicorn INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/unicorn/include")
            target_link_libraries(dfd_unicorn INTERFACE "${DFD_UNICORN_PREBUILT_LIB}")
        elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/unicorn/CMakeLists.txt")
            message(STATUS "[DFDRecomp] Compilando Unicorn Engine (submodulo, apenas x86)...")
            set(UNICORN_ARCH "x86" CACHE STRING "" FORCE)
            set(UNICORN_BUILD_TESTS OFF CACHE BOOL "" FORCE)
            set(UNICORN_INSTALL OFF CACHE BOOL "" FORCE)
            set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
            add_subdirectory(third_party/unicorn)
            add_library(dfd_unicorn INTERFACE)
            target_link_libraries(dfd_unicorn INTERFACE unicorn)
        else()
            message(FATAL_ERROR "[DFDRecomp] Submodulo Unicorn ausente! Execute: git submodule update --init --recursive")
        endif()
    endif()
    add_subdirectory(runtime)
endif()

if(DFD_BUILD_RECOMPILER)
    add_subdirectory(recompiler)
endif()

if(DFD_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
