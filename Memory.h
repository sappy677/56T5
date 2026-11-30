#pragma once
#include <Windows.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace co {

// ---- pure helpers (checkable without the game) ----
struct Pattern {
    std::vector<std::uint8_t> bytes;
    std::vector<bool> fixed;  // true = byte must match, false = wildcard
};

// "48 8B ? ? 89" or "48 8B ?? ?? 89". Returns nullopt on any malformed token.
std::optional<Pattern> ParsePattern(const std::string& text);
// Start offsets of every full match inside data.
std::vector<std::size_t> FindAll(std::span<const std::uint8_t> data, const Pattern& pattern);
// "0x1F", "1f". Hex digits only, 1..16 digits.
std::optional<std::uint64_t> ParseHex(const std::string& text);

// ---- process-local memory ----
// Partial read/write counts as failure.
bool ReadMem(const void* address, void* out, std::size_t size);
bool WriteMem(void* address, const void* data, std::size_t size);
bool IsPlausibleUserPtr(std::uintptr_t p);
bool IsExecutableAddress(std::uintptr_t address);

struct ModuleInfo {
    std::uintptr_t base = 0;
    std::uint32_t imageSize = 0;
};
// Validates MZ / PE signatures; returns SizeOfImage from the headers.
std::optional<ModuleInfo> GetModuleInfo(const std::wstring& name);
bool InModule(const ModuleInfo& module, std::uintptr_t address);
// Scans executable sections only. Requires exactly one match; otherwise nullopt + error.
std::optional<std::uintptr_t> ScanExecutableUnique(const ModuleInfo& module, const Pattern& pattern,
                                                   std::string& error);
}
