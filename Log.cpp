#include "Log.h"

#include <Windows.h>

#include <fstream>
#include <mutex>

namespace co {
namespace {
std::mutex g_mutex;
std::wstring g_path;
}

void LogInit(const std::wstring& path) {
    std::lock_guard lock(g_mutex);
    g_path = path;
}

void Log(const std::string& line) {
    const std::string full = "[CrystalOptimizer] " + line + "\n";
    OutputDebugStringA(full.c_str());
    std::lock_guard lock(g_mutex);
    if (g_path.empty()) return;
    std::ofstream f(g_path, std::ios::app | std::ios::binary);
    if (f) f << full;
}
}
