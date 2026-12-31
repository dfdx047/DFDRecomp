# Biblioteca de runtime DFDRecomp (PC host e Android .so)
set(DFD_RUNTIME_SOURCES
    src/env.cpp
    src/memory.cpp
    src/heap.cpp
    src/kernel.cpp
    src/runtime.cpp
    src/guest_setjmp.cpp
    src/win32_hle.cpp
    src/dxt_etc2.cpp
    src/android_platform.cpp
)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64" OR (ANDROID AND ANDROID_ABI STREQUAL "arm64-v8a"))
    list(APPEND DFD_RUNTIME_SOURCES src/arm64_trampoline.S)
endif()

if(DFD_ENABLE_UNICORN)
    list(APPEND DFD_RUNTIME_SOURCES src/unicorn_fallback.cpp)
endif()

add_library(dfd_runtime STATIC ${DFD_RUNTIME_SOURCES})

if(DFD_ENABLE_THINLTO AND NOT MSVC)
    target_compile_options(dfd_runtime PRIVATE -flto=thin)
endif()
if(DFD_PGO_GENERATE AND NOT MSVC)
    target_compile_options(dfd_runtime PRIVATE -fprofile-generate)
elseif(DFD_PGO_USE AND NOT MSVC)
    target_compile_options(dfd_runtime PRIVATE "-fprofile-use=${DFD_PGO_USE}" -Wno-profile-instr-out-of-date -Wno-profile-instr-unprofiled)
endif()

target_include_directories(dfd_runtime
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_SOURCE_DIR}/third_party/sse2neon"
)

target_link_libraries(dfd_runtime
    PUBLIC
        dfd_project_options
)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64" OR ANDROID)
    target_compile_definitions(dfd_runtime PUBLIC DFD_USE_SSE2NEON=1)
endif()

if(DFD_ENABLE_UNICORN)
    target_compile_definitions(dfd_runtime PUBLIC DFD_HAS_UNICORN=1)
    target_link_libraries(dfd_runtime PUBLIC dfd_unicorn)
endif()

if(ANDROID)
    # Nome da .so varia por variante ARMv8 (-DDFD_ANDROID_LIB_NAME=dfd_runtime_v8 ou dfd_runtime_v82)
    if(NOT DFD_ANDROID_LIB_NAME)
        set(DFD_ANDROID_LIB_NAME "dfd_runtime_v8")
    endif()
    add_library(${DFD_ANDROID_LIB_NAME} SHARED
        src/android_jni.cpp
    )
    if(DFD_ENABLE_THINLTO)
        target_link_options(${DFD_ANDROID_LIB_NAME} PRIVATE -flto=thin)
    endif()
    if(DFD_PGO_GENERATE)
        target_link_options(${DFD_ANDROID_LIB_NAME} PRIVATE -fprofile-generate)
    elseif(DFD_PGO_USE)
        target_link_options(${DFD_ANDROID_LIB_NAME} PRIVATE "-fprofile-use=${DFD_PGO_USE}")
    endif()
    target_link_libraries(${DFD_ANDROID_LIB_NAME}
        PRIVATE
            dfd_runtime
            android
            log
    )
endif()
