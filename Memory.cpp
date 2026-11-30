#include "Memory.h"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <sstream>

namespace co {

std::optional<Pattern> ParsePattern(const std::string& text) {
    Pattern p;
    std::istringstream in(text);
    std::string tok;
    while (in >> tok) {
        if (tok == "?" || tok == "??") {
            p.bytes.push_back(0);
            p.fixed.push_back(false);
            continue;
        }
        if (tok.size() != 2 || !std::isxdigit(static_cast<unsigned char>(tok[0])) ||
            !std::isxdigit(static_cast<unsigned char>(tok[1]))) {
            return std::nullopt;
        }
        p.bytes.push_back(static_cast<std::uint8_t>(std::stoul(tok, nullptr, 16)));
        p.fixed.push_back(true);
    }
    if (p.bytes.empty()) return std::nullopt;
    if (std::none_of(p.fixed.begin(), p.fixed.end(), [](bool b) { return b; })) return std::nullopt;
    return p;
}

std::vector<std::size_t> FindAll(std::span<const std::uint8_t> data, const Pattern& pattern) {
    std::vector<std::size_t> out;
    const std::size_t n = pattern.bytes.size();
    if (n == 0 || data.size() < n) return out;
    for (std::size_t i = 0; i + n <= data.size(); ++i) {
        bool ok = true;
        for (std::size_t j = 0; j < n; ++j) {
            if (pattern.fixed[j] && data[i + j] != pattern.bytes[j]) { ok = false; break; }
        }
        if (ok) out.push_back(i);
    }
    return out;
}

std::optional<std::uint64_t> ParseHex(const std::string& text) {
    std::string s = text;
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s.erase(0, 2);
    if (s.empty() || s.size() > 16) return std::nullopt;
    std::uint64_t v = 0;
    for (char c : s) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return std::nullopt;
        const unsigned d = std::isdigit(static_cast<unsigned char>(c))
                               ? static_cast<unsigned>(c - '0')
                               : static_cast<unsigned>(std::tolower(static_cast<unsigned char>(c)) - 'a' + 10);
        v = (v << 4) | d;
    }
    return v;
}

bool ReadMem(const void* address, void* out, std::size_t size) {
    if (!address || !out || size == 0) return false;
    SIZE_T got = 0;
    return ReadProcessMemory(GetCurrentProcess(), address, out, size, &got) && got == size;
}

bool WriteMem(void* address, const void* data, std::size_t size) {
    if (!address || !data || size == 0) return false;
    SIZE_T put = 0;
    return WriteProcessMemory(GetCurrentProcess(), address, data, size, &put) && put == size;
}

bool IsPlausibleUserPtr(std::uintptr_t p) {
    return p >= 0x10000 && p <= 0x00007FFFFFFEFFFFull;
}

bool IsExecutableAddress(std::uintptr_t address) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<void*>(address), &mbi, sizeof mbi) != sizeof mbi) return false;
    if (mbi.State != MEM_COMMIT) return false;
    const DWORD prot = mbi.Protect & 0xFF;
    return prot == PAGE_EXECUTE || prot == PAGE_EXECUTE_READ || prot == PAGE_EXECUTE_READWRITE ||
           prot == PAGE_EXECUTE_WRITECOPY;
}

std::optional<ModuleInfo> GetModuleInfo(const std::wstring& name) {
    HMODULE h = GetModuleHandleW(name.c_str());
    if (!h) return std::nullopt;
    const auto base = reinterpret_cast<std::uintptr_t>(h);
    IMAGE_DOS_HEADER dos{};
    if (!ReadMem(h, &dos, sizeof dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        dos.e_lfanew > 0x10000) {
        return std::nullopt;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadMem(reinterpret_cast<void*>(base + static_cast<std::uintptr_t>(dos.e_lfanew)), &nt, sizeof nt) ||
        nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return std::nullopt;
    }
    return ModuleInfo{base, nt.OptionalHeader.SizeOfImage};
}

bool InModule(const ModuleInfo& m, std::uintptr_t address) {
    return address >= m.base && address - m.base < m.imageSize;
}

std::optional<std::uintptr_t> ScanExecutableUnique(const ModuleInfo& m, const Pattern& pattern,
                                                   std::string& error) {
    IMAGE_DOS_HEADER dos{};
    if (!ReadMem(reinterpret_cast<void*>(m.base), &dos, sizeof dos)) { error = "cannot read DOS header"; return std::nullopt; }
    const std::uintptr_t ntAddr = m.base + static_cast<std::uintptr_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadMem(reinterpret_cast<void*>(ntAddr), &nt, sizeof nt)) { error = "cannot read NT headers"; return std::nullopt; }
    const unsigned count = nt.FileHeader.NumberOfSections;
    if (count == 0 || count > 96) { error = "implausible section count"; return std::nullopt; }

    const std::uintptr_t secTable = ntAddr + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                                    nt.FileHeader.SizeOfOptionalHeader;
    constexpr std::size_t kStep = 1u << 20;
    const std::size_t plen = pattern.bytes.size();
    std::vector<std::uintptr_t> hits;
    std::vector<std::uint8_t> buf;

    for (unsigned i = 0; i < count; ++i) {
        IMAGE_SECTION_HEADER s{};
        if (!ReadMem(reinterpret_cast<void*>(secTable + i * sizeof s), &s, sizeof s)) {
            error = "cannot read section header";
            return std::nullopt;
        }
        if (!(s.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        const std::size_t size = s.Misc.VirtualSize;
        if (size == 0) continue;
        if (static_cast<std::uint64_t>(s.VirtualAddress) + size > m.imageSize) {
            error = "executable section exceeds image size";
            return std::nullopt;
        }
        const std::uintptr_t secBase = m.base + s.VirtualAddress;
        for (std::size_t pos = 0; pos < size; pos += kStep) {
            const std::size_t len = std::min(kStep + plen - 1, size - pos);
            buf.resize(len);
            if (!ReadMem(reinterpret_cast<void*>(secBase + pos), buf.data(), len)) {
                error = "partial read while scanning executable section";
                return std::nullopt;
            }
            for (std::size_t off : FindAll(buf, pattern)) {
                if (off < kStep) hits.push_back(secBase + pos + off);
            }
        }
    }
    if (hits.empty()) { error = "pattern not found"; return std::nullopt; }
    if (hits.size() > 1) { error = "pattern not unique (" + std::to_string(hits.size()) + " matches)"; return std::nullopt; }
    return hits.front();
}
}
