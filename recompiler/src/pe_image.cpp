#include "dfd/pe_image.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <sstream>

namespace dfd {

namespace {

constexpr uint16_t kDosMagic          = 0x5A4D;     // "MZ"
constexpr uint32_t kPeSignature       = 0x00004550; // "PE\0\0"
constexpr uint16_t kMachineI386       = 0x014C;
constexpr uint16_t kOptionalMagicPe32 = 0x010B;
constexpr uint16_t kMachineAmd64      = 0x8664;
constexpr uint16_t kOptionalMagicPe32Plus = 0x020B;

constexpr size_t kDirExport     = 0;
constexpr size_t kDirImport     = 1;
constexpr size_t kDirException  = 3;
constexpr size_t kDirBaseReloc  = 5;
constexpr size_t kDirTls        = 9;
constexpr size_t kDirLoadConfig = 10;

constexpr uint8_t kRelocHighLow = 3; // IMAGE_REL_BASED_HIGHLOW (x86 32-bit)
constexpr uint8_t kRelocDir64   = 10; // IMAGE_REL_BASED_DIR64 (x64)

} // namespace

uint16_t PeImage::raw_u16(size_t off) const {
    return static_cast<uint16_t>(raw_[off]) |
           (static_cast<uint16_t>(raw_[off + 1]) << 8);
}

uint64_t PeImage::raw_u64(size_t off) const {
    return static_cast<uint64_t>(raw_u32(off)) | (static_cast<uint64_t>(raw_u32(off + 4)) << 32);
}

uint32_t PeImage::raw_u32(size_t off) const {
    return static_cast<uint32_t>(raw_[off]) |
           (static_cast<uint32_t>(raw_[off + 1]) << 8) |
           (static_cast<uint32_t>(raw_[off + 2]) << 16) |
           (static_cast<uint32_t>(raw_[off + 3]) << 24);
}

bool PeImage::load_from_file(const std::filesystem::path& path, std::string& erro_msg) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) {
        erro_msg = "Nao foi possivel abrir o arquivo PE: " + path.string();
        return false;
    }
    const std::streamsize size = file.tellg();
    if (size <= 0) {
        erro_msg = "Arquivo PE vazio ou ilegivel: " + path.string();
        return false;
    }
    file.seekg(0, std::ios::beg);
    std::vector<uint8_t> bytes(static_cast<size_t>(size));
    if (!file.read(reinterpret_cast<char*>(bytes.data()), size)) {
        erro_msg = "Falha ao ler bytes do arquivo PE: " + path.string();
        return false;
    }
    return load_from_bytes(std::move(bytes), path.filename().string(), erro_msg);
}

bool PeImage::load_from_bytes(std::vector<uint8_t> bytes, std::string source_name, std::string& erro_msg) {
    raw_ = std::move(bytes);
    source_name_ = std::move(source_name);
    sections_.clear();
    imports_.clear();
    iat_va_to_import_.clear();
    exports_.clear();
    relocations_.clear();
    reloc_sites_.clear();
    pdata_entries_.clear();
    data_dirs_.clear();
    tls_info_ = {};
    load_config_ = {};

    if (!parse_headers(erro_msg)) {
        return false;
    }

    parse_exports();
    parse_imports();
    parse_relocations();
    parse_pdata();
    parse_tls();
    parse_load_config();

    return true;
}

bool PeImage::parse_headers(std::string& erro_msg) {
    if (raw_.size() < 0x40) {
        erro_msg = "Arquivo pequeno demais para conter cabecalho DOS valido.";
        return false;
    }
    if (raw_u16(0) != kDosMagic) {
        erro_msg = "Assinatura DOS invalida (esperado 'MZ').";
        return false;
    }

    const uint32_t pe_offset = raw_u32(0x3C);
    if (pe_offset + 24 > raw_.size()) {
        erro_msg = "Offset do cabecalho PE fora dos limites do arquivo.";
        return false;
    }
    if (raw_u32(pe_offset) != kPeSignature) {
        erro_msg = "Assinatura PE invalida (esperado 'PE\\0\\0').";
        return false;
    }

    // COFF File Header (20 bytes apos assinatura PE)
    const size_t coff_off = pe_offset + 4;
    machine_              = raw_u16(coff_off + 0);
    const uint16_t num_sections   = raw_u16(coff_off + 2);
    timestamp_            = raw_u32(coff_off + 4);
    const uint16_t opt_hdr_size   = raw_u16(coff_off + 16);
    file_characteristics_ = raw_u16(coff_off + 18);

    if (machine_ != kMachineI386 && machine_ != kMachineAmd64) {
        std::ostringstream oss;
        oss << "Arquitetura nao suportada: 0x" << std::hex << machine_
            << " (DFDRecomp suporta PE32 x86 i386 / 0x014C e PE32+ x64 / 0x8664).";
        erro_msg = oss.str();
        return false;
    }

    const size_t opt_off = coff_off + 20;
    if (opt_hdr_size < 96 || opt_off + opt_hdr_size > raw_.size()) {
        erro_msg = "Optional Header PE32 truncado ou invalido.";
        return false;
    }

    const uint16_t opt_magic = raw_u16(opt_off);
    const uint16_t want_magic = machine_ == kMachineAmd64 ? kOptionalMagicPe32Plus : kOptionalMagicPe32;
    if (opt_magic != want_magic) {
        std::ostringstream oss;
        oss << "Formato Optional Header invalido: 0x" << std::hex << opt_magic << " (esperado 0x" << want_magic
            << " para a maquina 0x" << machine_ << ").";
        erro_msg = oss.str();
        return false;
    }
    is_pe32_plus_ = opt_magic == kOptionalMagicPe32Plus;
    if (is_pe32_plus_ && opt_hdr_size < 112) {
        erro_msg = "Optional Header PE32+ truncado ou invalido.";
        return false;
    }

    linker_major_  = raw_[opt_off + 2];
    linker_minor_  = raw_[opt_off + 3];
    entry_rva_     = raw_u32(opt_off + 16);
    size_of_image_ = raw_u32(opt_off + 56);
    subsystem_     = raw_u16(opt_off + 68);
    if (is_pe32_plus_) {
        // PE32+: ImageBase de 8 bytes em +24, sem BaseOfData; diretorios em +112.
        preferred_image_base64_ = raw_u64(opt_off + 24);
        if (size_of_image_ >= 0xF0000000u - kX64RebaseBase) {
            erro_msg = "Imagem PE32+ grande demais para o rebase em 32 bits.";
            return false;
        }
        image_base_ = kX64RebaseBase;
    } else {
        image_base_ = raw_u32(opt_off + 28);
        preferred_image_base64_ = image_base_;
    }
    const size_t nrva_off = opt_off + (is_pe32_plus_ ? 108 : 92);
    const uint32_t num_rva_sizes = std::min<uint32_t>(raw_u32(nrva_off), 16u);

    const size_t dd_off = opt_off + (is_pe32_plus_ ? 112 : 96);
    data_dirs_.resize(num_rva_sizes);
    for (uint32_t i = 0; i < num_rva_sizes; ++i) {
        const size_t entry_off = dd_off + static_cast<size_t>(i) * 8;
        if (entry_off + 8 <= opt_off + opt_hdr_size) {
            data_dirs_[i].rva  = raw_u32(entry_off);
            data_dirs_[i].size = raw_u32(entry_off + 4);
        }
    }

    // Tabela de secoes (40 bytes por secao)
    const size_t sec_table_off = opt_off + opt_hdr_size;
    if (sec_table_off + static_cast<size_t>(num_sections) * 40 > raw_.size()) {
        erro_msg = "Tabela de secoes PE fora dos limites do arquivo.";
        return false;
    }

    sections_.reserve(num_sections);
    for (uint16_t i = 0; i < num_sections; ++i) {
        const size_t off = sec_table_off + static_cast<size_t>(i) * 40;
        PeSection sec{};
        char name_buf[9]{};
        std::memcpy(name_buf, raw_.data() + off, 8);
        sec.name            = std::string(name_buf);
        sec.virtual_size    = raw_u32(off + 8);
        sec.virtual_address = raw_u32(off + 12);
        sec.raw_size        = raw_u32(off + 16);
        sec.raw_offset      = raw_u32(off + 20);
        sec.characteristics = raw_u32(off + 36);
        sections_.push_back(std::move(sec));
    }

    return true;
}

const PeSection* PeImage::find_section_by_rva(uint32_t rva) const {
    for (const auto& sec : sections_) {
        const uint32_t span = std::max(sec.virtual_size, sec.raw_size);
        if (rva >= sec.virtual_address && rva < sec.virtual_address + span) {
            return &sec;
        }
    }
    return nullptr;
}

const PeSection* PeImage::find_section_by_va(uint32_t va) const {
    if (va < image_base_) return nullptr;
    return find_section_by_rva(va - image_base_);
}

bool PeImage::is_va_in_image(uint32_t va) const {
    return va >= image_base_ && (va - image_base_) < size_of_image_;
}

bool PeImage::is_va_in_executable_section(uint32_t va) const {
    const auto* sec = find_section_by_va(va);
    return sec != nullptr && sec->is_executable();
}

std::optional<uint32_t> PeImage::rva_to_offset(uint32_t rva) const {
    for (const auto& sec : sections_) {
        if (rva >= sec.virtual_address && rva < sec.virtual_address + sec.raw_size) {
            const uint32_t file_off = sec.raw_offset + (rva - sec.virtual_address);
            if (file_off < raw_.size()) {
                return file_off;
            }
            return std::nullopt;
        }
    }
    // Cabecalhos antes da primeira secao
    if (!sections_.empty() && rva < sections_[0].virtual_address && rva < raw_.size()) {
        return rva;
    }
    return std::nullopt;
}

std::optional<uint32_t> PeImage::va_to_offset(uint32_t va) const {
    if (va < image_base_) return std::nullopt;
    return rva_to_offset(va - image_base_);
}

const uint8_t* PeImage::ptr_at_va(uint32_t va, size_t min_bytes) const {
    if (va < image_base_) return nullptr;
    const uint32_t rva = va - image_base_;
    const auto* sec = find_section_by_rva(rva);
    if (!sec) return nullptr;
    const uint32_t rel = rva - sec->virtual_address;
    if (rel >= sec->raw_size || static_cast<size_t>(sec->raw_size - rel) < min_bytes) {
        return nullptr;
    }
    const size_t file_off = static_cast<size_t>(sec->raw_offset) + rel;
    if (file_off + min_bytes > raw_.size()) {
        return nullptr;
    }
    return raw_.data() + file_off;
}

std::span<const uint8_t> PeImage::slice_at_va(uint32_t va, size_t max_bytes) const {
    if (va < image_base_) return {};
    const uint32_t rva = va - image_base_;
    const auto* sec = find_section_by_rva(rva);
    if (!sec) return {};
    const uint32_t rel = rva - sec->virtual_address;
    if (rel >= sec->raw_size) return {};
    const size_t file_off = static_cast<size_t>(sec->raw_offset) + rel;
    if (file_off >= raw_.size()) return {};
    const size_t avail_sec = sec->raw_size - rel;
    const size_t avail_file = raw_.size() - file_off;
    const size_t len = std::min({max_bytes, avail_sec, avail_file});
    return std::span<const uint8_t>(raw_.data() + file_off, len);
}

bool PeImage::read_u8(uint32_t va, uint8_t& out) const {
    const uint8_t* p = ptr_at_va(va, 1);
    if (!p) return false;
    out = *p;
    return true;
}

bool PeImage::read_u16(uint32_t va, uint16_t& out) const {
    const uint8_t* p = ptr_at_va(va, 2);
    if (!p) return false;
    out = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
    return true;
}

bool PeImage::read_u32(uint32_t va, uint32_t& out) const {
    const uint8_t* p = ptr_at_va(va, 4);
    if (!p) return false;
    out = static_cast<uint32_t>(p[0]) |
          (static_cast<uint32_t>(p[1]) << 8) |
          (static_cast<uint32_t>(p[2]) << 16) |
          (static_cast<uint32_t>(p[3]) << 24);
    return true;
}

std::optional<std::string> PeImage::read_cstring_rva(uint32_t rva, size_t max_len) const {
    auto off = rva_to_offset(rva);
    if (!off) return std::nullopt;
    std::string out;
    for (size_t i = 0; i < max_len && (*off + i) < raw_.size(); ++i) {
        const char ch = static_cast<char>(raw_[*off + i]);
        if (ch == '\0') return out;
        out.push_back(ch);
    }
    return std::nullopt;
}

std::optional<std::string> PeImage::read_cstring_va(uint32_t va, size_t max_len) const {
    if (va < image_base_) return std::nullopt;
    return read_cstring_rva(va - image_base_, max_len);
}

const PeImportSymbol* PeImage::find_import_by_iat_va(uint32_t va) const {
    auto it = iat_va_to_import_.find(va);
    if (it == iat_va_to_import_.end()) return nullptr;
    return &imports_[it->second];
}

void PeImage::parse_exports() {
    if (data_dirs_.size() <= kDirExport) return;
    const auto dir = data_dirs_[kDirExport];
    if (dir.rva == 0 || dir.size == 0) return;

    auto off = rva_to_offset(dir.rva);
    if (!off || *off + 40 > raw_.size()) return;

    const uint32_t ordinal_base      = raw_u32(*off + 16);
    const uint32_t num_functions     = raw_u32(*off + 20);
    const uint32_t num_names         = raw_u32(*off + 24);
    const uint32_t addr_funcs_rva    = raw_u32(*off + 28);
    const uint32_t addr_names_rva    = raw_u32(*off + 32);
    const uint32_t addr_ordinals_rva = raw_u32(*off + 36);

    auto funcs_off = rva_to_offset(addr_funcs_rva);
    if (!funcs_off) return;

    // Mapeia indice de funcao -> nome exportado
    std::unordered_map<uint32_t, std::string> idx_to_name;
    auto names_off = rva_to_offset(addr_names_rva);
    auto ords_off  = rva_to_offset(addr_ordinals_rva);
    if (names_off && ords_off) {
        for (uint32_t i = 0; i < num_names; ++i) {
            const size_t n_off = *names_off + static_cast<size_t>(i) * 4;
            const size_t o_off = *ords_off  + static_cast<size_t>(i) * 2;
            if (n_off + 4 > raw_.size() || o_off + 2 > raw_.size()) break;
            const uint32_t name_rva = raw_u32(n_off);
            const uint16_t func_idx = raw_u16(o_off);
            if (auto s = read_cstring_rva(name_rva)) {
                idx_to_name[func_idx] = *s;
            }
        }
    }

    for (uint32_t i = 0; i < num_functions; ++i) {
        const size_t f_off = *funcs_off + static_cast<size_t>(i) * 4;
        if (f_off + 4 > raw_.size()) break;
        const uint32_t func_rva = raw_u32(f_off);
        if (func_rva == 0) continue;

        PeExportSymbol exp{};
        exp.ordinal = ordinal_base + i;
        exp.rva     = func_rva;
        exp.va      = image_base_ + func_rva;
        if (auto it = idx_to_name.find(i); it != idx_to_name.end()) {
            exp.name = it->second;
        }
        // Forwarder: RVA cai dentro do proprio diretorio de exportacao
        if (func_rva >= dir.rva && func_rva < dir.rva + dir.size) {
            exp.is_forwarder = true;
            if (auto fwd = read_cstring_rva(func_rva)) {
                exp.forwarder_name = *fwd;
            }
        }
        exports_.push_back(std::move(exp));
    }
}

void PeImage::parse_imports() {
    if (data_dirs_.size() <= kDirImport) return;
    const auto dir = data_dirs_[kDirImport];
    if (dir.rva == 0) return;

    auto desc_off_opt = rva_to_offset(dir.rva);
    if (!desc_off_opt) return;

    size_t desc_off = *desc_off_opt;
    while (desc_off + 20 <= raw_.size()) {
        const uint32_t orig_first_thunk = raw_u32(desc_off + 0);
        const uint32_t name_rva         = raw_u32(desc_off + 12);
        const uint32_t first_thunk      = raw_u32(desc_off + 16);
        if (orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0) {
            break;
        }

        const std::string dll_name = read_cstring_rva(name_rva).value_or("<dll_desconhecida>");
        const uint32_t lookup_rva  = orig_first_thunk != 0 ? orig_first_thunk : first_thunk;
        auto lookup_off_opt        = rva_to_offset(lookup_rva);

        if (lookup_off_opt) {
            size_t thunk_idx = 0;
            const size_t thunk_size = is_pe32_plus_ ? 8 : 4;
            while (true) {
                const size_t entry_off = *lookup_off_opt + thunk_idx * thunk_size;
                if (entry_off + thunk_size > raw_.size()) break;
                // PE32+: thunk de 8 bytes, ordinal no bit 63; o RVA do nome cabe nos 31 bits baixos.
                const uint64_t thunk_raw = is_pe32_plus_ ? raw_u64(entry_off) : raw_u32(entry_off);
                if (thunk_raw == 0) break;
                const bool by_ordinal = is_pe32_plus_ ? (thunk_raw >> 63) != 0 : (thunk_raw & 0x80000000u) != 0;
                const uint32_t thunk_val = static_cast<uint32_t>(thunk_raw & 0x7FFFFFFFu);

                PeImportSymbol sym{};
                sym.dll_name  = dll_name;
                sym.thunk_rva = first_thunk + static_cast<uint32_t>(thunk_idx * thunk_size);
                sym.iat_va    = image_base_ + sym.thunk_rva;

                if (by_ordinal) {
                    sym.by_ordinal = true;
                    sym.ordinal    = static_cast<uint16_t>(thunk_val & 0xFFFFu);
                } else {
                    sym.by_ordinal = false;
                    // IMAGE_IMPORT_BY_NAME: uint16_t Hint + string ASCII terminada em \0
                    if (auto hint_off = rva_to_offset(thunk_val); hint_off && *hint_off + 2 < raw_.size()) {
                        sym.ordinal = raw_u16(*hint_off);
                        sym.func_name = read_cstring_rva(thunk_val + 2).value_or("<sem_nome>");
                    }
                }

                const size_t idx = imports_.size();
                iat_va_to_import_[sym.iat_va] = idx;
                imports_.push_back(std::move(sym));
                ++thunk_idx;
            }
        }
        desc_off += 20;
    }
}

void PeImage::parse_relocations() {
    if (data_dirs_.size() <= kDirBaseReloc) return;
    const auto dir = data_dirs_[kDirBaseReloc];
    if (dir.rva == 0 || dir.size == 0) return;

    auto base_off_opt = rva_to_offset(dir.rva);
    if (!base_off_opt) return;

    const size_t start = *base_off_opt;
    const size_t end   = std::min(raw_.size(), start + static_cast<size_t>(dir.size));
    size_t cursor      = start;

    while (cursor + 8 <= end) {
        const uint32_t page_rva   = raw_u32(cursor + 0);
        const uint32_t block_size = raw_u32(cursor + 4);
        if (block_size < 8 || cursor + block_size > end) {
            break;
        }
        const size_t num_entries = (block_size - 8) / 2;
        for (size_t i = 0; i < num_entries; ++i) {
            const uint16_t entry = raw_u16(cursor + 8 + i * 2);
            const uint8_t  type  = static_cast<uint8_t>(entry >> 12);
            const uint16_t delta = static_cast<uint16_t>(entry & 0x0FFFu);
            if (type == kRelocDir64 && is_pe32_plus_) {
                // O alvo de 64 bits e convertido para o VA rebaseado (so os que caem dentro da imagem).
                const uint32_t site_rva = page_rva + delta;
                const uint32_t site_va  = image_base_ + site_rva;
                if (auto off = rva_to_offset(site_rva); off && *off + 8 <= raw_.size()) {
                    const uint64_t target64 = raw_u64(*off);
                    if (target64 >= preferred_image_base64_ &&
                        target64 - preferred_image_base64_ < size_of_image_) {
                        const uint32_t target_va =
                            image_base_ + static_cast<uint32_t>(target64 - preferred_image_base64_);
                        relocations_.push_back(PeRelocation{site_rva, site_va, target_va, type});
                        reloc_sites_.insert(site_va);
                    }
                }
            } else if (type == kRelocHighLow) {
                const uint32_t site_rva = page_rva + delta;
                const uint32_t site_va  = image_base_ + site_rva;
                uint32_t target_va = 0;
                if (read_u32(site_va, target_va)) {
                    relocations_.push_back(PeRelocation{site_rva, site_va, target_va, type});
                    reloc_sites_.insert(site_va);
                }
            }
        }
        cursor += block_size;
    }
}

void PeImage::parse_pdata() {
    if (data_dirs_.size() <= kDirException) return;
    const auto dir = data_dirs_[kDirException];
    if (dir.rva == 0 || dir.size < 12) return;

    auto off = rva_to_offset(dir.rva);
    if (!off) return;

    const size_t count = dir.size / 12;
    for (size_t i = 0; i < count; ++i) {
        const size_t e_off = *off + i * 12;
        if (e_off + 12 > raw_.size()) break;
        const uint32_t b = raw_u32(e_off + 0);
        const uint32_t e = raw_u32(e_off + 4);
        const uint32_t u = raw_u32(e_off + 8);
        if (b == 0 && e == 0) continue;
        // Em .pdata (estilo x64/ARM/WinCE), entradas costumam ser RVAs ou VAs
        const uint32_t b_va = (b >= image_base_) ? b : (image_base_ + b);
        const uint32_t e_va = (e >= image_base_) ? e : (image_base_ + e);
        const uint32_t u_va = (u == 0) ? 0 : ((u >= image_base_) ? u : (image_base_ + u));
        pdata_entries_.push_back(PePdataEntry{b_va, e_va, u_va});
    }
}

void PeImage::parse_tls() {
    // PE32+: os diretorios TLS e Load Config tem campos de 8 bytes; ainda nao lidos no x64.
    if (is_pe32_plus_) return;
    if (data_dirs_.size() <= kDirTls) return;
    const auto dir = data_dirs_[kDirTls];
    if (dir.rva == 0 || dir.size < 24) return;

    auto off = rva_to_offset(dir.rva);
    if (!off || *off + 24 > raw_.size()) return;

    tls_info_.present       = true;
    tls_info_.start_data_va = raw_u32(*off + 0);
    tls_info_.end_data_va   = raw_u32(*off + 4);
    tls_info_.index_va      = raw_u32(*off + 8);
    tls_info_.callbacks_va  = raw_u32(*off + 12);

    if (tls_info_.callbacks_va != 0) {
        uint32_t cur = tls_info_.callbacks_va;
        for (size_t i = 0; i < 64; ++i) {
            uint32_t cb_va = 0;
            if (!read_u32(cur, cb_va) || cb_va == 0) break;
            if (is_va_in_executable_section(cb_va)) {
                tls_info_.callback_vas.push_back(cb_va);
            }
            cur += 4;
        }
    }
}

void PeImage::parse_load_config() {
    // PE32+: os diretorios TLS e Load Config tem campos de 8 bytes; ainda nao lidos no x64.
    if (is_pe32_plus_) return;
    if (data_dirs_.size() <= kDirLoadConfig) return;
    const auto dir = data_dirs_[kDirLoadConfig];
    if (dir.rva == 0 || dir.size < 64) return;

    auto off = rva_to_offset(dir.rva);
    if (!off || *off + 64 > raw_.size()) return;

    const uint32_t struct_size = raw_u32(*off + 0);
    if (struct_size < 64 || *off + struct_size > raw_.size()) return;

    load_config_.present = true;
    // IMAGE_LOAD_CONFIG_DIRECTORY32: SecurityCookie @ +0x3C (60), SEHandlerTable @ +0x40 (64), SEHandlerCount @ +0x44 (68)
    load_config_.security_cookie_va = raw_u32(*off + 60);
    if (struct_size >= 72 && *off + 72 <= raw_.size()) {
        load_config_.seh_handler_table_va = raw_u32(*off + 64);
        load_config_.seh_handler_count    = raw_u32(*off + 68);

        if (load_config_.seh_handler_table_va != 0 && load_config_.seh_handler_count > 0) {
            const uint32_t capped = std::min<uint32_t>(load_config_.seh_handler_count, 4096u);
            for (uint32_t i = 0; i < capped; ++i) {
                uint32_t handler_rva = 0;
                if (!read_u32(load_config_.seh_handler_table_va + i * 4, handler_rva)) break;
                const uint32_t handler_va = image_base_ + handler_rva;
                if (is_va_in_executable_section(handler_va)) {
                    load_config_.seh_handler_vas.push_back(handler_va);
                }
            }
        }
    }

    // PE32 IMAGE_LOAD_CONFIG_DIRECTORY32.VolatileMetadataPointer @ +0x9C (156), estruturado pelo MSVC /volatile:metadata
    if (struct_size >= 160 && *off + 160 <= raw_.size()) {
        const uint32_t vol_va = raw_u32(*off + 156);
        if (vol_va != 0 && is_va_in_image(vol_va)) {
            uint32_t v_size = 0, acc_rva = 0, acc_size = 0, rng_rva = 0, rng_size = 0;
            if (read_u32(vol_va + 0, v_size) && v_size >= 24 &&
                read_u32(vol_va + 8, acc_rva) && read_u32(vol_va + 12, acc_size) &&
                read_u32(vol_va + 16, rng_rva) && read_u32(vol_va + 20, rng_size)) {
                load_config_.has_volatile_metadata = true;
                load_config_.volatile_metadata_va = vol_va;
                const uint32_t acc_cnt = std::min<uint32_t>(acc_size / 4u, 262144u);
                for (uint32_t i = 0; i < acc_cnt; ++i) {
                    uint32_t rva = 0;
                    if (!read_u32(image_base_ + acc_rva + i * 4u, rva)) break;
                    load_config_.volatile_access_rvas.push_back(rva);
                }
                const uint32_t rng_cnt = std::min<uint32_t>(rng_size / 8u, 65536u);
                for (uint32_t i = 0; i < rng_cnt; ++i) {
                    uint32_t rva = 0, sz = 0;
                    if (!read_u32(image_base_ + rng_rva + i * 8u, rva) ||
                        !read_u32(image_base_ + rng_rva + i * 8u + 4u, sz)) break;
                    load_config_.volatile_info_ranges.push_back(PeVolatileRange{rva, sz});
                }
            }
        }
    }

    // Fingerprinting automatico de Unity/Mono (FEX MonoHacks / Box64 UnityPlayer) e Intel oneTBB
    for (const auto& imp : imports_) {
        std::string low = imp.dll_name;
        for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (low.find("mono") != std::string::npos || low.find("unityplayer") != std::string::npos) {
            load_config_.has_unity_mono_imports = true;
            break;
        }
    }
    const std::string_view raw_sv(reinterpret_cast<const char*>(raw_.data()), raw_.size());
    if (raw_sv.find("N3tbb6detail2r110task_proxyE") != std::string_view::npos ||
        raw_sv.find("wait_context_vertex") != std::string_view::npos) {
        load_config_.has_onetbb_rtti = true;
    }
}

} // namespace dfd
