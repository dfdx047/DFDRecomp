#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace dfd {

// Caracteristicas relevantes das secoes PE (IMAGE_SCN_*)
constexpr uint32_t kPeSecCntCode         = 0x00000020;
constexpr uint32_t kPeSecCntInitData     = 0x00000040;
constexpr uint32_t kPeSecCntUninitData   = 0x00000080;
constexpr uint32_t kPeSecMemExecute      = 0x20000000;
constexpr uint32_t kPeSecMemRead         = 0x40000000;
constexpr uint32_t kPeSecMemWrite        = 0x80000000;

struct PeSection {
    std::string name;
    uint32_t virtual_address = 0;   // RVA
    uint32_t virtual_size = 0;
    uint32_t raw_offset = 0;
    uint32_t raw_size = 0;
    uint32_t characteristics = 0;

    uint32_t va_start(uint32_t image_base) const { return image_base + virtual_address; }
    uint32_t va_end(uint32_t image_base) const {
        const uint32_t span = virtual_size > raw_size ? virtual_size : raw_size;
        return image_base + virtual_address + span;
    }
    bool is_executable() const {
        return (characteristics & (kPeSecMemExecute | kPeSecCntCode)) != 0;
    }
    bool is_readable() const { return (characteristics & kPeSecMemRead) != 0; }
    bool is_writable() const { return (characteristics & kPeSecMemWrite) != 0; }
    bool is_readonly_data() const {
        return !is_executable() && is_readable() && !is_writable();
    }
};

struct PeImportSymbol {
    std::string dll_name;
    std::string func_name;       // Vazio se importado apenas por ordinal
    uint16_t ordinal = 0;
    bool by_ordinal = false;
    uint32_t iat_va = 0;         // VA do slot na IAT (onde chamadas indiretas leem o ponteiro)
    uint32_t thunk_rva = 0;

    std::string display_name() const {
        if (by_ordinal) {
            return dll_name + "!#" + std::to_string(ordinal);
        }
        return dll_name + "!" + func_name;
    }
};

struct PeExportSymbol {
    std::string name;
    uint32_t ordinal = 0;
    uint32_t rva = 0;
    uint32_t va = 0;
    bool is_forwarder = false;
    std::string forwarder_name;
};

struct PeRelocation {
    uint32_t site_rva = 0;       // RVA onde o endereco relocado esta armazenado
    uint32_t site_va = 0;        // VA onde o endereco relocado esta armazenado
    uint32_t target_va = 0;      // Valor de 32 bits lido nesse local (endereco alvo)
    uint8_t  type = 0;           // Tipo PE (3 = IMAGE_REL_BASED_HIGHLOW)
};

struct PePdataEntry {
    uint32_t begin_va = 0;
    uint32_t end_va = 0;
    uint32_t unwind_va = 0;
};

struct PeTlsInfo {
    bool present = false;
    uint32_t start_data_va = 0;
    uint32_t end_data_va = 0;
    uint32_t index_va = 0;
    uint32_t callbacks_va = 0;
    std::vector<uint32_t> callback_vas;
};

struct PeVolatileRange {
    uint32_t rva_start = 0;
    uint32_t size = 0;
};

struct PeLoadConfigInfo {
    bool present = false;
    uint32_t security_cookie_va = 0;   // Cookie /GS
    uint32_t seh_handler_table_va = 0;
    uint32_t seh_handler_count = 0;
    std::vector<uint32_t> seh_handler_vas;

    // PE /volatile:metadata (FEX-Emu / Box64 / ARM64EC): permite elidir TSO no modulo inteiro exceto nos RVAs volateis!
    bool has_volatile_metadata = false;
    uint32_t volatile_metadata_va = 0;
    std::vector<uint32_t> volatile_access_rvas;
    std::vector<PeVolatileRange> volatile_info_ranges;

    // Assinaturas automaticas de engines (Unity/Mono SPSC 0x80/0x84/0xC0/0xC4 e Intel oneTBB)
    bool has_unity_mono_imports = false;
    bool has_onetbb_rtti = false;
};

struct PeDataDirectory {
    uint32_t rva = 0;
    uint32_t size = 0;
};

// Representacao completa de um executavel/DLL PE32 (Windows x86 32-bit) ou PE32+ (x64, so analise por enquanto)
class PeImage {
public:
    bool load_from_file(const std::filesystem::path& path, std::string& erro_msg);
    bool load_from_bytes(std::vector<uint8_t> bytes, std::string source_name, std::string& erro_msg);

    // Informacoes gerais do cabecalho
    const std::string& source_name() const { return source_name_; }
    size_t file_size() const { return raw_.size(); }
    uint16_t machine() const { return machine_; }
    uint32_t timestamp() const { return timestamp_; }
    uint16_t characteristics() const { return file_characteristics_; }
    uint16_t subsystem() const { return subsystem_; }
    uint8_t  linker_major() const { return linker_major_; }
    uint8_t  linker_minor() const { return linker_minor_; }
    uint32_t image_base() const { return image_base_; }
    uint32_t size_of_image() const { return size_of_image_; }
    uint32_t entry_rva() const { return entry_rva_; }
    uint32_t entry_va() const { return entry_rva_ ? (image_base_ + entry_rva_) : 0; }
    bool is_dll() const { return (file_characteristics_ & 0x2000u) != 0; }

    // PE32+ (x64, maquina 0x8664). A imagem e vista rebaseada em kX64RebaseBase: os VAs continuam de 32 bits
    // (o x64 do Windows enderecia tudo dentro da imagem por RVA ou RIP-relative), e as relocacoes DIR64 ja saem
    // com o alvo rebaseado. O runtime x64 mapeia a imagem na mesma base baixa (ver docs/x64.md).
    static constexpr uint32_t kX64RebaseBase = 0x10000000u;
    bool is_pe32_plus() const { return is_pe32_plus_; }
    uint64_t preferred_image_base64() const { return preferred_image_base64_; }

    // Estruturas extraidas
    const std::vector<PeSection>& sections() const { return sections_; }
    const std::vector<PeImportSymbol>& imports() const { return imports_; }
    const std::vector<PeExportSymbol>& exports() const { return exports_; }
    const std::vector<PeRelocation>& relocations() const { return relocations_; }
    const std::vector<PePdataEntry>& pdata_entries() const { return pdata_entries_; }
    const PeTlsInfo& tls_info() const { return tls_info_; }
    const PeLoadConfigInfo& load_config() const { return load_config_; }

    // Consultas rapidas O(1)
    const PeImportSymbol* find_import_by_iat_va(uint32_t va) const;
    bool has_relocation_at(uint32_t site_va) const { return reloc_sites_.contains(site_va); }
    const PeSection* find_section_by_va(uint32_t va) const;
    const PeSection* find_section_by_rva(uint32_t rva) const;
    bool is_va_in_executable_section(uint32_t va) const;
    bool is_va_in_image(uint32_t va) const;

    // Conversao de enderecos e leitura segura da imagem
    std::optional<uint32_t> rva_to_offset(uint32_t rva) const;
    std::optional<uint32_t> va_to_offset(uint32_t va) const;
    const uint8_t* ptr_at_va(uint32_t va, size_t min_bytes = 1) const;
    std::span<const uint8_t> slice_at_va(uint32_t va, size_t max_bytes) const;

    bool read_u8(uint32_t va, uint8_t& out) const;
    bool read_u16(uint32_t va, uint16_t& out) const;
    bool read_u32(uint32_t va, uint32_t& out) const;
    std::optional<std::string> read_cstring_rva(uint32_t rva, size_t max_len = 512) const;
    std::optional<std::string> read_cstring_va(uint32_t va, size_t max_len = 512) const;

private:
    bool parse_headers(std::string& erro_msg);
    void parse_exports();
    void parse_imports();
    void parse_relocations();
    void parse_pdata();
    void parse_tls();
    void parse_load_config();

    uint16_t raw_u16(size_t off) const;
    uint32_t raw_u32(size_t off) const;
    uint64_t raw_u64(size_t off) const;

    std::string source_name_;
    std::vector<uint8_t> raw_;

    uint16_t machine_ = 0;
    uint32_t timestamp_ = 0;
    uint16_t file_characteristics_ = 0;
    uint16_t subsystem_ = 0;
    uint8_t  linker_major_ = 0;
    uint8_t  linker_minor_ = 0;
    uint32_t image_base_ = 0;
    uint32_t size_of_image_ = 0;
    uint32_t entry_rva_ = 0;
    bool is_pe32_plus_ = false;
    uint64_t preferred_image_base64_ = 0;

    std::vector<PeDataDirectory> data_dirs_;
    std::vector<PeSection> sections_;
    std::vector<PeImportSymbol> imports_;
    std::unordered_map<uint32_t, size_t> iat_va_to_import_;
    std::vector<PeExportSymbol> exports_;
    std::vector<PeRelocation> relocations_;
    std::unordered_set<uint32_t> reloc_sites_;
    std::vector<PePdataEntry> pdata_entries_;
    PeTlsInfo tls_info_{};
    PeLoadConfigInfo load_config_{};
};

} // namespace dfd
