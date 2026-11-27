# Biblioteca do recompilador (reutilizavel pelos testes unitarios e pelo CLI)
add_library(dfd_recomp_core STATIC
    src/config.cpp
    src/profile_db.cpp
    src/pe_image.cpp
    src/analyzer.cpp
    src/report.cpp
    src/codegen.cpp
    src/codegen_fp_simd.cpp
)

target_include_directories(dfd_recomp_core
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

target_link_libraries(dfd_recomp_core
    PUBLIC
        dfd_project_options
        dfd_tomlplusplus
        Zydis
)

# Executavel principal da ferramenta offline
add_executable(dfd_recomp
    src/main.cpp
)

target_link_libraries(dfd_recomp
    PRIVATE
        dfd_recomp_core
)
