#!/bin/bash
# Teste rapido do front end x64 e regressao do x32: compila os exemplos com clang + lld-link, roda o dfd_recomp
# e confere funcoes, tabela de switch e --emit. Uso: tests/run_x64_frontend.sh [build/linux-release]
set -u
B=${1:-build/linux-release}; R=$B/recompiler/dfd_recomp; O=build/x64test
mkdir -p "$O"
cc() { clang -target "$1" -O1 -fno-stack-protector -c "$2" -o "$3"; }
cc x86_64-pc-windows-msvc tests/sample_guest_x64.c "$O/x64.obj" &&
  lld-link /entry:main /subsystem:console /nodefaultlib /dynamicbase /out:"$O/sample_guest_x64.exe" "$O/x64.obj" || exit 1
cc i686-pc-windows-msvc tests/sample_guest_x86.c "$O/x86.obj" &&
  lld-link /entry:guest_main@0 /subsystem:console /nodefaultlib /dynamicbase /out:"$O/sample_guest_x86.exe" "$O/x86.obj" || exit 1
fail=0
check() { if grep -qE "$2" "$1"; then echo "ok   $3"; else echo "FALHA $3"; fail=1; fi; }
"$R" --pe "$O/sample_guest_x64.exe" --report "$O/x64.txt" --quiet >/dev/null 2>&1
check "$O/x64.txt" 'PE32\+ \(x64\)' "x64: reconhecido como PE32+"
check "$O/x64.txt" 'Total de funcoes descobertas : 6' "x64: 6 funcoes (main, walk, pick, 3 ops)"
check "$O/x64.txt" 'Excecoes \(.pdata\) : 2' "x64: .pdata lido"
check "$O/x64.txt" 'Jump tables detectadas *: 1 \(limite provado por cmp: 1' "x64: switch relativo com limite provado"
check "$O/x64.txt" 'total de casos: 8' "x64: 8 casos"
check "$O/x64.txt" 'Erros de decodificacao *: 0' "x64: nenhum erro de decodificacao"
"$R" --pe "$O/sample_guest_x64.exe" --emit "$O/emit64" --quiet >/dev/null 2>&1 && { echo "FALHA x64: --emit deveria recusar"; fail=1; } || echo "ok   x64: --emit recusado"
"$R" --pe "$O/sample_guest_x86.exe" --report "$O/x86.txt" --quiet >/dev/null 2>&1
check "$O/x86.txt" 'EXE PE32 \(x86 i386\)' "x86: reconhecido como PE32"
check "$O/x86.txt" 'Total de funcoes descobertas : 6' "x86: 6 funcoes"
check "$O/x86.txt" 'total de casos: 6' "x86: switch de 6 casos"
rm -rf "$O/emit86"; "$R" --pe "$O/sample_guest_x86.exe" --emit "$O/emit86" --quiet 2>&1 | grep -q '0 traps' && echo "ok   x86: --emit sem traps" || { echo "FALHA x86: --emit"; fail=1; }
rm -rf "$O/emit86" "$O/emit64"
exit $fail
