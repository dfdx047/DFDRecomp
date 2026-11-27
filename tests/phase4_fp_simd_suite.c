// Suite PE32 x86-32 da Fase 4: x87 + SSE + SSE2 + casos de borda (0, NaN, +/-inf, overflow) + SEH fs:[0]
#include <stdint.h>

int _fltused = 0;

typedef float v4sf __attribute__((vector_size(16)));
typedef int32_t v4si __attribute__((vector_size(16)));

// Teste x87: aritmetica, divisao por zero (-> inf), trig (sin/cos/atan2), conversao fistp overflow (-> 0x80000000)
__attribute__((noinline))
void test_x87_math(const float* in, float* out, int32_t* iout) {
    double a = (double)in[0];
    double b = (double)in[1];
    double res = 0.0;
    double s = 0.0, c = 0.0;
    int32_t iv0 = 0, iv1 = 0;

    __asm__ volatile (
        "fldl %1\n\t"
        "fldl %2\n\t"
        "faddp\n\t"
        "fldl %1\n\t"
        "fmulp\n\t"
        "fldl %2\n\t"
        "fdivrp\n\t"   // st0 = b / ((a+b)*a) -> testa divisao por zero = inf!
        "fstpl %0\n\t"
        : "=m"(res)
        : "m"(a), "m"(b)
        : "st"
    );

    __asm__ volatile (
        "fldl %2\n\t"
        "fsincos\n\t"
        "fstpl %1\n\t" // ST(0) = cos
        "fstpl %0\n\t" // ST(1) = sin
        : "=m"(s), "=m"(c)
        : "m"(a)
        : "st"
    );

    double big = 1e20;
    double normal = a * 3.5;
    __asm__ volatile (
        "fldl %2\n\t"
        "fistpl %0\n\t"
        "fldl %3\n\t"
        "fistpl %1\n\t" // overflow -> 0x80000000!
        : "=m"(iv0), "=m"(iv1)
        : "m"(normal), "m"(big)
        : "st"
    );

    out[0] = (float)res;
    out[1] = (float)s;
    out[2] = (float)c;
    iout[0] = iv0;
    iout[1] = iv1;
}

// Teste SSE/SSE2: vetores, shufps, minps/maxps com NaN, rsqrtps(0)=+inf, cvttss2si overflow, cmpps, movmskps, pshufd, paddd
__attribute__((noinline))
uint32_t test_sse_edge_cases(const float* a_ptr, const float* b_ptr, float* out_ptr, int32_t* iout) {
    v4sf va = *(const v4sf*)a_ptr;
    v4sf vb = *(const v4sf*)b_ptr;
    v4sf sum = va + vb;
    v4sf prod = va * vb;

    v4sf minv, maxv, rsqv;
    uint32_t mask = 0;
    int32_t cvt_ov = 0;

    __asm__ volatile (
        "movaps %3, %%xmm0\n\t"
        "movaps %4, %%xmm1\n\t"
        "minps  %%xmm1, %%xmm0\n\t"
        "movaps %%xmm0, %0\n\t"

        "movaps %3, %%xmm0\n\t"
        "maxps  %%xmm1, %%xmm0\n\t"
        "movaps %%xmm0, %1\n\t"

        "movaps %3, %%xmm0\n\t"
        "shufps $0x1B, %%xmm1, %%xmm0\n\t"
        "cmpps  $1, %%xmm1, %%xmm0\n\t"
        "movmskps %%xmm0, %2\n\t"
        : "=m"(minv), "=m"(maxv), "=r"(mask)
        : "m"(va), "m"(vb)
        : "xmm0", "xmm1"
    );

    // Testa rsqrtss(0.0f) -> +inf (NUNCA NaN!) e cvttss2si(1e20f) -> 0x80000000
    float zero = 0.0f;
    float huge = 1e20f;
    float rsq0 = 0.0f;
    __asm__ volatile (
        "movss %2, %%xmm0\n\t"
        "rsqrtss %%xmm0, %%xmm0\n\t"
        "movss %%xmm0, %0\n\t"
        "movss %3, %%xmm1\n\t"
        "cvttss2si %%xmm1, %1\n\t"
        : "=m"(rsq0), "=r"(cvt_ov)
        : "m"(zero), "m"(huge)
        : "xmm0", "xmm1"
    );

    *(v4sf*)(out_ptr + 0)  = sum;
    *(v4sf*)(out_ptr + 4)  = prod;
    *(v4sf*)(out_ptr + 8)  = minv;
    *(v4sf*)(out_ptr + 12) = maxv;
    out_ptr[16] = rsq0;
    iout[0] = cvt_ov;
    return mask;
}

// Teste de leitura/escrita em FS:[0] (SEH frame basico) e FS:[0x2C] (TLS estatico)
__attribute__((noinline))
uint32_t test_seh_and_tls_fs(void) {
    uint32_t old_seh = 0;
    uint32_t tls_ptr = 0;
    __asm__ volatile (
        "movl %%fs:0, %0\n\t"
        "movl %%fs:0x2C, %1\n\t"
        : "=r"(old_seh), "=r"(tls_ptr)
    );
    return old_seh ^ tls_ptr;
}

uint32_t __stdcall phase4_entry(const float* in_a, const float* in_b, float* out_f, int32_t* out_i) {
    test_x87_math(in_a, out_f + 20, out_i + 2);
    uint32_t mask = test_sse_edge_cases(in_a, in_b, out_f, out_i);
    uint32_t fs_val = test_seh_and_tls_fs();
    return mask ^ fs_val;
}
