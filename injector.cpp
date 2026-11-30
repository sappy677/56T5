// Injector.exe - waits for the OderSo process and loads CrystalOptimizer.dll into it.
// Usage: Injector.exe [--watch] [--process name.exe] [--dll C:\full\path\CrystalOptimizer.dll]
// Defaults come from the [Injector] section of crystal_optimizer.ini next to this exe.
#include <Windows.h>
#include <TlHelp32.h>

#include <cstdio>
#include <algorithm>
#include <cwchar>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace {

struct Handle {
    HANDLE h = nullptr;
    explicit Handle(HANDLE x = nullptr) : h(x) {}
    ~Handle() { if (*this) CloseHandle(h); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    explicit operator bool() const { return h && h != INVALID_HANDLE_VALUE; }
};

struct RemoteBuffer {
    HANDLE process;
    void* ptr = nullptr;
    bool release = true;
    explicit RemoteBuffer(HANDLE p) : process(p) {}
    ~RemoteBuffer() { if (ptr && release) VirtualFreeEx(process, ptr, 0, MEM_RELEASE); }
    RemoteBuffer(const RemoteBuffer&) = delete;
    RemoteBuffer& operator=(const RemoteBuffer&) = delete;
};

std::vector<DWORD> FindPids(const std::wstring& exe) {
    std::vector<DWORD> out;
    Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) return out;
    PROCESSENTRY32W e{};
    e.dwSize = sizeof e;
    for (BOOL ok = Process32FirstW(snap.h, &e); ok; ok = Process32NextW(snap.h, &e)) {
        if (_wcsicmp(e.szExeFile, exe.c_str()) == 0) out.push_back(e.th32ProcessID);
    }
    return out;
}

// nullopt = could not tell (process still starting); retry later.
std::optional<bool> ModuleLoaded(DWORD pid, const std::wstring& moduleName) {
    Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!snap) return std::nullopt;
    MODULEENTRY32W e{};
    e.dwSize = sizeof e;
    for (BOOL ok = Module32FirstW(snap.h, &e); ok; ok = Module32NextW(snap.h, &e)) {
        if (_wcsicmp(e.szModule, moduleName.c_str()) == 0) return true;
    }
    return false;
}

// Returns empty string on success, otherwise the reason.
std::string Inject(DWORD pid, const std::wstring& dllPath) {
    Handle proc(OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
                                PROCESS_VM_WRITE | PROCESS_VM_READ,
                            FALSE, pid));
    if (!proc) return "OpenProcess failed, error " + std::to_string(GetLastError()) +
                      " (run the injector at the same privilege level as the target)";

    USHORT processMachine = 0, nativeMachine = 0;
    if (!IsWow64Process2(proc.h, &processMachine, &nativeMachine)) return "IsWow64Process2 failed";
    if (processMachine != IMAGE_FILE_MACHINE_UNKNOWN || nativeMachine != IMAGE_FILE_MACHINE_AMD64)
        return "target is not a native x64 process";

    const SIZE_T bytes = (dllPath.size() + 1) * sizeof(wchar_t);
    RemoteBuffer buf(proc.h);
    buf.ptr = VirtualAllocEx(proc.h, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf.ptr) return "VirtualAllocEx failed, error " + std::to_string(GetLastError());
    SIZE_T written = 0;
    if (!WriteProcessMemory(proc.h, buf.ptr, dllPath.c_str(), bytes, &written) || written != bytes)
        return "WriteProcessMemory failed or partial";

    const FARPROC loadLibrary = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    if (!loadLibrary) return "LoadLibraryW not found";
    Handle thread(CreateRemoteThread(proc.h, nullptr, 0,
                                     reinterpret_cast<LPTHREAD_START_ROUTINE>(loadLibrary), buf.ptr, 0,
                                     nullptr));
    if (!thread) return "CreateRemoteThread failed, error " + std::to_string(GetLastError());

    if (WaitForSingleObject(thread.h, 15000) != WAIT_OBJECT_0) {
        buf.release = false;  // the remote thread may still read the path; leak instead of freeing
        return "LoadLibraryW did not return within 15 s";
    }
    DWORD exitCode = 0;
    if (!GetExitCodeThread(thread.h, &exitCode)) return "GetExitCodeThread failed";
    if (exitCode == 0) return "LoadLibraryW returned NULL in the target (missing file or dependency, or DllMain refused)";
    return {};
}

std::wstring IniString(const std::filesystem::path& ini, const wchar_t* key) {
    wchar_t buf[1024]{};
    GetPrivateProfileStringW(L"Injector", key, L"", buf, 1024, ini.c_str());
    return buf;
}

std::filesystem::path SelfDir() {
    wchar_t p[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, p, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return {};
    return std::filesystem::path(p).parent_path();
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
    const std::filesystem::path dir = SelfDir();
    const std::filesystem::path ini = dir / L"crystal_optimizer.ini";
    std::wstring processName = IniString(ini, L"ProcessName");
    std::wstring dll = IniString(ini, L"DllPath");
    bool watch = false;

    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--watch") == 0) watch = true;
        else if (wcscmp(argv[i], L"--process") == 0 && i + 1 < argc) processName = argv[++i];
        else if (wcscmp(argv[i], L"--dll") == 0 && i + 1 < argc) dll = argv[++i];
        else { std::fwprintf(stderr, L"unknown argument: %ls\n", argv[i]); return 2; }
    }
    if (processName.empty()) {
        std::fwprintf(stderr, L"UNSET: process name. Set [Injector] ProcessName in the ini or pass --process.\n");
        return 2;
    }
    std::filesystem::path dllPath = dll.empty() ? dir / L"CrystalOptimizer.dll" : std::filesystem::path(dll);
    std::error_code ec;
    dllPath = std::filesystem::absolute(dllPath, ec);
    if (ec || !std::filesystem::is_regular_file(dllPath, ec)) {
        std::fwprintf(stderr, L"DLL not found: %ls\n", dllPath.c_str());
        return 2;
    }
    const std::wstring dllFile = dllPath.filename().wstring();

    std::wprintf(L"waiting for %ls (%ls)...\n", processName.c_str(), watch ? L"watch mode" : L"single shot");
    std::vector<DWORD> done;  // PIDs already handled in this run
    for (;;) {
        for (DWORD pid : FindPids(processName)) {
            if (std::find(done.begin(), done.end(), pid) != done.end()) continue;
            const auto loaded = ModuleLoaded(pid, dllFile);
            if (!loaded) continue;  // still starting, retry next tick
            if (*loaded) { done.push_back(pid); continue; }
            const std::string err = Inject(pid, dllPath.wstring());
            if (err.empty()) {
                std::printf("injected into PID %lu\n", pid);
                done.push_back(pid);
            } else {
                std::fprintf(stderr, "PID %lu: %s (will retry)\n", pid, err.c_str());
            }
        }
        if (!watch && !done.empty()) return 0;
        Sleep(500);
    }
}
