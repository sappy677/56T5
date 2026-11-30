#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "Memory.h"

namespace co {

// Every build-dependent value. std::nullopt / empty = UNSET, never 0.
struct BuildConfig {
    std::wstring moduleName;                              // empty = unset
    std::optional<std::uint32_t> imageSize;               // SizeOfImage, build identity
    std::optional<std::uint64_t> attackFnRva;             // RVA from module base
    std::string attackFnPattern;                          // empty = unset
    std::optional<std::int32_t> attackFnPatternAdjust;    // bytes, match -> function start
    std::optional<std::uint32_t> entityTypeOffset;
    std::optional<std::uint32_t> entityTypeSize;          // 1, 2, 4 or 8
    std::optional<std::uint64_t> crystalTypeValue;
    std::optional<std::uint32_t> entityRemovedOffset;
    std::optional<std::uint32_t> entityRemovedValue;      // 0..255
};

struct Target {
    ModuleInfo module;
    std::uintptr_t attackFn = 0;  // runtime VA
    std::uint32_t typeOffset = 0;
    std::uint32_t typeSize = 0;
    std::uint64_t crystalType = 0;
    std::uint32_t removedOffset = 0;
    std::uint8_t removedValue = 0;
};

BuildConfig LoadConfig(const std::wstring& iniPath, std::vector<std::string>& problems);
// nullopt + problems when anything needed is missing or fails validation.
std::optional<Target> Resolve(const BuildConfig& cfg, std::vector<std::string>& problems);
// Marks a crystal entity removed client-side. False if not a crystal or any check failed.
bool TryOptimize(const Target& t, std::uintptr_t entity);
}
