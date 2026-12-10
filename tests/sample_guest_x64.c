// Programa PE32+ x64 de teste para o front end x64 do DFDRecomp (analise: PE32+, .pdata, RIP-relative, imports
// de 8 bytes, relocacoes DIR64). Compilar: clang -target x86_64-pc-windows-msvc -O1 -fno-stack-protector -c ...
// e lld-link /entry:main /subsystem:console /nodefaultlib (ver tests/run_x64_frontend.sh).
typedef unsigned long long u64;

static u64 g_table[8] = {1, 2, 3, 5, 8, 13, 21, 34};

__declspec(noinline) static u64 op_add(u64 a, u64 b) { return a + b; }
__declspec(noinline) static u64 op_mul(u64 a, u64 b) { return a * b; }
__declspec(noinline) static u64 op_xor(u64 a, u64 b) { return a ^ (b << 7); }

// Ponteiros de funcao inicializados estaticamente: relocacoes DIR64 para codigo.
static u64 (*g_ops[3])(u64, u64) = {op_add, op_mul, op_xor};

__declspec(noinline) static u64 pick(u64 k, u64 v) {
    switch (k & 7) {  // jump table de RVAs de 4 bytes no x64
        case 0: return v + 11;
        case 1: return v * 3;
        case 2: return v ^ 0x5555;
        case 3: return v - 7;
        case 4: return v << 3;
        case 5: return v >> 2;
        case 6: return ~v;
        default: return v;
    }
}

__declspec(noinline) static u64 walk(u64 seed) {
    u64 acc = seed;
    for (int i = 0; i < 8; ++i) {
        acc = g_ops[i % 3](acc, g_table[i]);  // RIP-relative + chamada indireta
        acc = pick(acc, acc + (u64)i);
    }
    return acc;
}

int main(void) {
    return (int)(walk(0x1234) & 0x7F);
}
