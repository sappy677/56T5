#include <Windows.h>

#include <MinHook.h>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "Config.h"
#include "Log.h"

namespace {

// ASSUMPTION (unconfirmed, see report): the attack function takes exactly (this, target) in
// rcx/rdx. The return value is passed through rax untouched, so any return type survives.
using AttackFn = std::uintptr_t(__fastcall*)(void* self, void* target);

co::Target g_target;
AttackFn g_original = nullptr;
std::atomic<bool> g_loggedFirstHit{false};
std::atomic<bool> g_started{false};  // some clients call DllMain/LoadLibrary more than once

std::uintptr_t __fastcall AttackDetour(void* self, void* target) {
    const std::uintptr_t result = g_original(self, target);
    if (co::TryOptimize(g_target, reinterpret_cast<std::uintptr_t>(target)) &&
        !g_loggedFirstHit.exchange(true)) {
        co::Log("first crystal marked removed (log once)");
    }
    return result;
}

// Owns MinHook state. Failed init and normal shutdown both go through Reset().
class HookGuard {
public:
    bool Install(void* target, void* detour, void** original) {
        if (MH_Initialize() != MH_OK) return false;
        initialized_ = true;
        if (MH_CreateHook(target, detour, original) != MH_OK) { Reset(); return false; }
        target_ = target;
        if (MH_EnableHook(target_) != MH_OK) { Reset(); return false; }
        return true;
    }
    void Reset() {
        if (target_) { MH_DisableHook(target_); MH_RemoveHook(target_); target_ = nullptr; }
        if (initialized_) { MH_Uninitialize(); initialized_ = false; }
    }
private:
    void* target_ = nullptr;
    bool initialized_ = false;
};

// Intentionally leaked: the hook may be reachable until process exit, so nothing tears down in
// static destructors.
HookGuard* const g_hook = new HookGuard;

DWORD WINAPI InitThread(LPVOID param) {
    if (g_started.exchange(true)) return 0;
    const auto self = static_cast<HMODULE>(param);

    // Stay loaded for the life of the process; no quiescence proof exists for FreeLibrary.
    HMODULE pinned = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                       reinterpret_cast<LPCWSTR>(&InitThread), &pinned);

    // Config/log directory. LoadLibrary-style injectors: next to the DLL. Manual-map injectors
    // (or clients that copy the DLL elsewhere): GetModuleFileNameW(self) can fail or point to a
    // folder without the ini, so fall back to the host exe folder, then %TEMP%.
    namespace fs = std::filesystem;
    std::vector<fs::path> candidates;
    wchar_t path[MAX_PATH]{};
    if (DWORD n = GetModuleFileNameW(self, path, MAX_PATH); n != 0 && n < MAX_PATH)
        candidates.push_back(fs::path(path).parent_path());
    wchar_t exe[MAX_PATH]{};
    if (DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH); n != 0 && n < MAX_PATH)
        candidates.push_back(fs::path(exe).parent_path());
    wchar_t tmp[MAX_PATH]{};
    if (DWORD n = GetTempPathW(MAX_PATH, tmp); n != 0 && n < MAX_PATH)
        candidates.push_back(fs::path(tmp));

    fs::path dir;
    std::error_code ec;
    for (const auto& c : candidates) {
        if (fs::is_regular_file(c / L"crystal_optimizer.ini", ec)) { dir = c; break; }
    }
    if (dir.empty() && !candidates.empty()) dir = candidates.front();  // no ini found anywhere
    if (dir.empty()) return 1;
    co::LogInit((dir / L"crystal_optimizer.log").wstring());
    co::Log("init start");

    std::vector<std::string> problems;
    const co::BuildConfig cfg = co::LoadConfig((dir / L"crystal_optimizer.ini").wstring(), problems);
    // Injected alongside the game: its module may not be loaded yet. Wait up to 60 s for it.
    if (!cfg.moduleName.empty()) {
        for (int i = 0; i < 120 && !GetModuleHandleW(cfg.moduleName.c_str()); ++i) Sleep(500);
    }
    const auto target = co::Resolve(cfg, problems);
    for (const auto& p : problems) co::Log(p);
    if (!target) {
        co::Log("feature gated: config incomplete or build mismatch, hook NOT installed");
        return 0;
    }

    g_target = *target;
    if (!g_hook->Install(reinterpret_cast<void*>(g_target.attackFn),
                         reinterpret_cast<void*>(&AttackDetour),
                         reinterpret_cast<void**>(&g_original))) {
        co::Log("hook install failed, rolled back");
        return 0;
    }
    co::Log("hook installed");
    return 0;
}
}  // namespace

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(inst);
        if (HANDLE t = CreateThread(nullptr, 0, InitThread, inst, 0, nullptr)) CloseHandle(t);
    }
    return TRUE;
}
