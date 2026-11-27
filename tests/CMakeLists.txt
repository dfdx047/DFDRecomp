# Testes automatizados do DFDRecomp
add_executable(dfd_phase1_tests
    test_phase1.cpp
)

target_link_libraries(dfd_phase1_tests
    PRIVATE
        dfd_recomp_core
)

add_test(NAME phase1_pe_and_analyzer COMMAND dfd_phase1_tests)
