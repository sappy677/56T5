#include "Config.h"

#include <Windows.h>

#include <charconv>
#include <limits>

#include "Log.h"

namespace co {
namespace {

constexpr std::uint32_t kMaxFieldOffset = 0x100000;

std::optional<std::string> ReadKey(const std::wstring& ini, const wchar_t* key,
                                   std::vector<std::string>& problems) {
    wchar_t buf[1024]{};
    const DWORD n = GetPrivateProfileStringW(L"Build", key, L"", buf, 1024, ini.c_str());
    std::string s;
    for (DWORD i = 0; i < n; ++i) {
        if (buf[i] > 0x7F) {
            problems.push_back("config key has non-ASCII characters, treated as unset");
            return std::nullopt;
        }
        s.push_back(static_cast<char>(buf[i]));
    }
    const auto b = s.find_first_not_of(" \t");
    if (b == std::string::npos) return std::nullopt;
    const auto e = s.find_last_not_of(" \t");
    return s.substr(b, e - b + 1);
}

std::optional<std::uint64_t> ReadHex(const std::wstring& ini, const wchar_t* key, const char* name,
                                     std::vector<std::string>& problems) {
    const auto s = ReadKey(ini, key, problems);
    if (!s) return std::nullopt;
    const auto v = ParseHex(*s);
    if (!v) problems.push_back(std::string(name) + ": not a valid hex number, treated as unset");
    return v;
}

template <class T>
std::optional<T> Narrow(std::optional<std::uint64_t> v, const char* name, std::vector<std::string>& problems) {
    if (!v) return std::nullopt;
    if (*v > static_cast<std::uint64_t>(std::numeric_limits<T>::max())) {
        problems.push_back(std::string(name) + ": value out of range, treated as unset");
        return std::nullopt;
    }
    return static_cast<T>(*v);
}
}  // namespace

BuildConfig LoadConfig(const std::wstring& iniPath, std::vector<std::string>& problems) {
    BuildConfig c;
    wchar_t mod[512]{};
    GetPrivateProfileStringW(L"Build", L"ModuleName", L"", mod, 512, iniPath.c_str());
    c.moduleName = mod;
    c.imageSize = Narrow<std::uint32_t>(ReadHex(iniPath, L"ImageSize", "ImageSize", problems), "ImageSize", problems);
    c.attackFnRva = ReadHex(iniPath, L"AttackFnRva", "AttackFnRva", problems);
    if (auto p = ReadKey(iniPath, L"AttackFnPattern", problems)) c.attackFnPattern = *p;
    if (auto a = ReadKey(iniPath, L"AttackFnPatternAdjust", problems)) {
        std::int32_t v = 0;
        const auto r = std::from_chars(a->data(), a->data() + a->size(), v);
        if (r.ec == std::errc{} && r.ptr == a->data() + a->size()) c.attackFnPatternAdjust = v;
        else problems.push_back("AttackFnPatternAdjust: not a decimal integer, treated as unset");
    }
    c.entityTypeOffset = Narrow<std::uint32_t>(ReadHex(iniPath, L"EntityTypeOffset", "EntityTypeOffset", problems), "EntityTypeOffset", problems);
    c.entityTypeSize = Narrow<std::uint32_t>(ReadHex(iniPath, L"EntityTypeSize", "EntityTypeSize", problems), "EntityTypeSize", problems);
    c.crystalTypeValue = ReadHex(iniPath, L"CrystalTypeValue", "CrystalTypeValue", problems);
    c.entityRemovedOffset = Narrow<std::uint32_t>(ReadHex(iniPath, L"EntityRemovedOffset", "EntityRemovedOffset", problems), "EntityRemovedOffset", problems);
    c.entityRemovedValue = Narrow<std::uint32_t>(ReadHex(iniPath, L"EntityRemovedValue", "EntityRemovedValue", problems), "EntityRemovedValue", problems);
    return c;
}

std::optional<Target> Resolve(const BuildConfig& c, std::vector<std::string>& problems) {
    const std::size_t before = problems.size();
    auto missing = [&](const char* k) { problems.push_back(std::string("UNSET: ") + k); };

    if (c.moduleName.empty()) missing("ModuleName");
    if (!c.imageSize) missing("ImageSize");
    if (!c.attackFnRva && c.attackFnPattern.empty()) missing("AttackFnRva or AttackFnPattern");
    if (!c.entityTypeOffset) missing("EntityTypeOffset");
    if (!c.entityTypeSize) missing("EntityTypeSize");
    if (!c.crystalTypeValue) missing("CrystalTypeValue");
    if (!c.entityRemovedOffset) missing("EntityRemovedOffset");
    if (!c.entityRemovedValue) missing("EntityRemovedValue");
    if (problems.size() != before) return std::nullopt;

    const auto size = *c.entityTypeSize;
    if (size != 1 && size != 2 && size != 4 && size != 8) problems.push_back("EntityTypeSize must be 1, 2, 4 or 8");
    if (*c.entityTypeOffset > kMaxFieldOffset) problems.push_back("EntityTypeOffset implausibly large");
    if (*c.entityRemovedOffset > kMaxFieldOffset) problems.push_back("EntityRemovedOffset implausibly large");
    if (*c.entityRemovedValue > 0xFF) problems.push_back("EntityRemovedValue must be 0..FF");
    if (size >= 1 && size <= 8 && size != 8 && *c.crystalTypeValue >> (size * 8) != 0)
        problems.push_back("CrystalTypeValue does not fit in EntityTypeSize bytes");
    if (problems.size() != before) return std::nullopt;

    const auto mod = GetModuleInfo(c.moduleName);
    if (!mod) { problems.push_back("module not loaded or headers invalid"); return std::nullopt; }
    if (mod->imageSize != *c.imageSize) {
        problems.push_back("module image size mismatch: config says " + std::to_string(*c.imageSize) +
                           " (decimal), loaded module is " + std::to_string(mod->imageSize) +
                           " (decimal) - wrong build, refusing");
        return std::nullopt;
    }

    std::uintptr_t fn = 0;
    if (c.attackFnRva) {
        if (*c.attackFnRva >= mod->imageSize) { problems.push_back("AttackFnRva outside module image"); return std::nullopt; }
        fn = mod->base + static_cast<std::uintptr_t>(*c.attackFnRva);
    } else {
        const auto pat = ParsePattern(c.attackFnPattern);
        if (!pat) { problems.push_back("AttackFnPattern malformed"); return std::nullopt; }
        std::string err;
        const auto hit = ScanExecutableUnique(*mod, *pat, err);
        if (!hit) { problems.push_back("AttackFnPattern: " + err); return std::nullopt; }
        fn = static_cast<std::uintptr_t>(static_cast<std::int64_t>(*hit) + c.attackFnPatternAdjust.value_or(0));
    }
    if (!InModule(*mod, fn) || !IsExecutableAddress(fn)) {
        problems.push_back("resolved attack function is not executable memory inside the module");
        return std::nullopt;
    }

    Target t;
    t.module = *mod;
    t.attackFn = fn;
    t.typeOffset = *c.entityTypeOffset;
    t.typeSize = size;
    t.crystalType = *c.crystalTypeValue;
    t.removedOffset = *c.entityRemovedOffset;
    t.removedValue = static_cast<std::uint8_t>(*c.entityRemovedValue);
    return t;
}

bool TryOptimize(const Target& t, std::uintptr_t entity) {
    if (!IsPlausibleUserPtr(entity) || !IsPlausibleUserPtr(entity + kMaxFieldOffset)) return false;
    std::uint64_t type = 0;  // little-endian: low bytes receive the field
    if (!ReadMem(reinterpret_cast<void*>(entity + t.typeOffset), &type, t.typeSize)) return false;
    if (type != t.crystalType) return false;
    std::uint8_t cur = 0;
    auto* flag = reinterpret_cast<void*>(entity + t.removedOffset);
    if (!ReadMem(flag, &cur, 1)) return false;
    if (cur == t.removedValue) return true;
    return WriteMem(flag, &t.removedValue, 1);
}
}
