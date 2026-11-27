#include "dfd/analyzer.hpp"
#include "dfd/config.hpp"
#include "dfd/pe_image.hpp"
#include "dfd/report.hpp"

#include <cstring>
#include <iostream>
#include <vector>

namespace {

void write_u16(std::vector<uint8_t>& buf, size_t off, uint16_t v) {
    buf[off + 0] = static_cast<uint8_t>(v & 0xFF);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}

void write_u32(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
    buf[off + 0] = static_cast<uint8_t>(v & 0xFF);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

// Constroi um PE32 x86 sintetico em memoria contendo:
// - .text (RVA 0x1000, VA 0x00401000):
//     * 0x00401000 (EntryPoint): chama 0x00401040 (direct call), depois switch (cmp eax, 2; ja +12; jmp [eax*4 + 0x00402000])
//     * 0x00401040 (callee): push ebp; mov ebp, esp; add eax, 1; pop ebp; ret
//     * 0x00401060 (vtable_fn0): mov eax, 1; ret
//     * 0x00401070 (vtable_fn1): in al, dx (nao suportada!); ret
// - .rdata (RVA 0x2000, VA 0x00402000):
//     * 0x00402000: jump table de 3 casos -> 0x00401020, 0x00401024, 0x00401028
//     * 0x00402020: vtable heuristica de 2 slots -> 0x00401060, 0x00401070
// - .reloc (RVA 0x3000): entradas HIGHLOW para os 3 slots da jump table + 2 slots da vtable
std::vector<uint8_t> build_synthetic_pe32() {
    std::vector<uint8_t> img(0x1000, 0); // 0x000..0x3FF headers, 0x400 .text, 0x800 .rdata, 0xC00 .reloc

    // DOS Header
    write_u16(img, 0x00, 0x5A4D); // MZ
    write_u32(img, 0x3C, 0x80);   // e_lfanew

    // PE Signature + COFF Header (20 bytes)
    const size_t pe = 0x80;
    write_u32(img, pe + 0, 0x00004550); // PE\0\0
    write_u16(img, pe + 4, 0x014C);     // i386
    write_u16(img, pe + 6, 3);          // 3 secoes
    write_u16(img, pe + 20, 224);       // SizeOfOptionalHeader
    write_u16(img, pe + 22, 0x0102);    // EXECUTABLE_IMAGE | 32BIT_MACHINE

    // Optional Header PE32
    const size_t opt = pe + 24;
    write_u16(img, opt + 0, 0x010B);     // PE32
    img[opt + 2] = 10;                   // Linker major
    write_u32(img, opt + 16, 0x1000);    // AddressOfEntryPoint
    write_u32(img, opt + 28, 0x00400000);// ImageBase
    write_u32(img, opt + 56, 0x4000);    // SizeOfImage
    write_u16(img, opt + 68, 3);         // Subsystem: CUI
    write_u32(img, opt + 92, 16);        // NumberOfRvaAndSizes

    // Data Directory[5] = BaseReloc em RVA 0x3000, tamanho 20 bytes
    write_u32(img, opt + 96 + 5 * 8 + 0, 0x3000);
    write_u32(img, opt + 96 + 5 * 8 + 4, 20);

    // Secoes (a partir de opt + 224 = 0x178)
    const size_t sec0 = opt + 224;
    auto write_sec = [&](size_t idx, const char* name, uint32_t vsz, uint32_t rva, uint32_t rsz, uint32_t roff, uint32_t ch) {
        const size_t o = sec0 + idx * 40;
        std::memcpy(img.data() + o, name, std::strlen(name));
        write_u32(img, o + 8, vsz);
        write_u32(img, o + 12, rva);
        write_u32(img, o + 16, rsz);
        write_u32(img, o + 20, roff);
        write_u32(img, o + 36, ch);
    };
    write_sec(0, ".text",  0x400, 0x1000, 0x400, 0x400, 0x60000020);
    write_sec(1, ".rdata", 0x400, 0x2000, 0x400, 0x800, 0x40000040);
    write_sec(2, ".reloc", 0x400, 0x3000, 0x400, 0xC00, 0x42000040);

    // Codigo em .text (file offset 0x400 == VA 0x00401000)
    // 0x00401000: E8 3B 00 00 00        call 0x00401040 (next = 0x401005, rel = 0x3B)
    // 0x00401005: 83 F8 02              cmp eax, 2
    // 0x00401008: 77 20                 ja  0x0040102A (default -> ret)
    // 0x0040100A: FF 24 85 00 20 40 00  jmp dword ptr [eax*4 + 0x00402000]
    const uint8_t entry_code[] = {
        0xE8, 0x3B, 0x00, 0x00, 0x00,
        0x83, 0xF8, 0x02,
        0x77, 0x20,
        0xFF, 0x24, 0x85, 0x00, 0x20, 0x40, 0x00,
    };
    std::memcpy(img.data() + 0x400, entry_code, sizeof(entry_code));

    // Casos do switch em 0x401020, 0x401024, 0x401028 e default em 0x40102A
    // case 0: xor eax, eax; ret (31 C0 C3)
    img[0x420] = 0x31; img[0x421] = 0xC0; img[0x422] = 0xC3;
    // case 1: inc eax; ret (40 C3)
    img[0x424] = 0x40; img[0x425] = 0xC3;
    // case 2: dec eax; ret (48 C3)
    img[0x428] = 0x48; img[0x429] = 0xC3;
    // default: ret (C3)
    img[0x42A] = 0xC3;

    // Callee em 0x00401040: push ebp; mov ebp, esp; add eax, 1; pop ebp; ret
    const uint8_t callee_code[] = { 0x55, 0x8B, 0xEC, 0x83, 0xC0, 0x01, 0x5D, 0xC3 };
    std::memcpy(img.data() + 0x440, callee_code, sizeof(callee_code));

    // vtable_fn0 em 0x00401060: mov eax, 1; ret
    const uint8_t vt0_code[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
    std::memcpy(img.data() + 0x460, vt0_code, sizeof(vt0_code));

    // vtable_fn1 em 0x00401070: in al, dx (0xEC -> nao suportada); ret (0xC3)
    // Nota: para passar em is_valid_code_entry, comeca com nop (0x90) seguido de in al, dx (0xEC) e ret
    const uint8_t vt1_code[] = { 0x90, 0xEC, 0xC3 };
    std::memcpy(img.data() + 0x470, vt1_code, sizeof(vt1_code));

    // .rdata (file offset 0x800 == VA 0x00402000)
    // Jump table (3 casos) em 0x00402000
    write_u32(img, 0x800, 0x00401020);
    write_u32(img, 0x804, 0x00401024);
    write_u32(img, 0x808, 0x00401028);

    // Vtable heuristica (2 slots) em 0x00402020
    write_u32(img, 0x820, 0x00401060);
    write_u32(img, 0x824, 0x00401070);

    // .reloc (file offset 0xC00 == RVA 0x3000): bloco para pagina 0x2000 com 5 entradas HIGHLOW (0x3000 | delta) + 1 padding
    write_u32(img, 0xC00, 0x2000); // PageRVA
    write_u32(img, 0xC04, 20);     // BlockSize (8 + 6*2)
    write_u16(img, 0xC08, 0x3000 | 0x000);
    write_u16(img, 0xC0A, 0x3000 | 0x004);
    write_u16(img, 0xC0C, 0x3000 | 0x008);
    write_u16(img, 0xC0E, 0x3000 | 0x020);
    write_u16(img, 0xC10, 0x3000 | 0x024);
    write_u16(img, 0xC12, 0x0000); // padding

    return img;
}

} // namespace

int main() {
    auto raw = build_synthetic_pe32();
    dfd::PeImage pe;
    std::string erro;
    if (!pe.load_from_bytes(std::move(raw), "sintetico_teste.exe", erro)) {
        std::cerr << "[FALHA] Parser PE32 rejeitou imagem sintetica valida: " << erro << "\n";
        return 1;
    }

    if (pe.image_base() != 0x00400000 || pe.entry_va() != 0x00401000 || pe.relocations().size() != 5) {
        std::cerr << "[FALHA] Cabecalho ou relocacoes incorretas.\n";
        return 1;
    }

    dfd::GameConfig cfg{};
    cfg.name = "Teste Sintetico Fase 1";
    dfd::Analyzer analyzer(pe, cfg);
    auto res = analyzer.run();

    // Verifica que todas as 4 funcoes foram descobertas (entry, callee, vt0, vt1) e NENHUM caso do switch virou funcao!
    auto has_func = [&](uint32_t va) {
        for (const auto& f : res.functions) {
            if (f.entry_va == va) return true;
        }
        return false;
    };

    if (!has_func(0x00401000) || !has_func(0x00401040) || !has_func(0x00401060) || !has_func(0x00401070)) {
        std::cerr << "[FALHA] Nem todas as funcoes esperadas foram descobertas (encontradas: "
                  << res.functions.size() << ").\n";
        return 1;
    }
    if (has_func(0x00401020) || has_func(0x00401024) || has_func(0x00401028)) {
        std::cerr << "[FALHA] Casos internos de switch foram promovidos indevidamente a funcoes!\n";
        return 1;
    }
    if (res.jump_tables.size() != 1 || res.jump_tables[0].targets.size() != 3 || !res.jump_tables[0].bound_proven) {
        std::cerr << "[FALHA] Jump table de 3 casos nao foi detectada corretamente.\n";
        return 1;
    }
    if (res.insn_stats.unsupported_total != 1 || !res.unsupported_insns.contains("in")) {
        std::cerr << "[FALHA] Instrucao sem suporte 'in' nao foi contabilizada no relatorio.\n";
        return 1;
    }

    const std::string text = dfd::generate_text_report(pe, cfg, res);
    if (text.find("NAO SUPORTADAS") == std::string::npos) {
        std::cerr << "[FALHA] Relatorio texto incompleto.\n";
        return 1;
    }

    std::cout << "[OK] Todos os testes unitarios da Fase 1 passaram!\n";
    return 0;
}
