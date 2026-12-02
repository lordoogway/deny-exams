#include <windows.h>
#include <winhttp.h>
#include <cwchar>
#include <mutex>
#include "MinHook.h"

namespace hooks {
    using BitBlt_t = BOOL(WINAPI*)(HDC, int, int, int, int, HDC, int, int, DWORD);
    using OleGetClipboard_t = HRESULT(WINAPI*)(void**);
    using WinHttpConnect_t = HINTERNET(WINAPI*)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
    using WinHttpWriteData_t = BOOL(WINAPI*)(HINTERNET, LPCVOID, DWORD, LPDWORD);

    inline BitBlt_t orig_bit_blt = nullptr;
    inline OleGetClipboard_t orig_ole_get_clipboard = nullptr;
    inline WinHttpConnect_t orig_winhttp_connect = nullptr;
    inline WinHttpWriteData_t orig_winhttp_write_data = nullptr;

    inline std::mutex mtx;
    inline bool replace_next_write = false;

    BOOL WINAPI bit_blt(HDC hdc, int x, int y, int cx, int cy, HDC hdc_src, int x1, int y1, DWORD rop) {
        std::lock_guard<std::mutex> lock(mtx);

        HWND hwnd = FindWindowA("Notepad", nullptr);
        RECT win{}, cap{ x1, y1, x1 + cx, y1 + cy }, hit{};
        bool hide = hwnd && IsWindowVisible(hwnd) && GetWindowRect(hwnd, &win) && IntersectRect(&hit, &cap, &win);

        if (hide) ShowWindow(hwnd, SW_HIDE);
        BOOL res = orig_bit_blt(hdc, x, y, cx, cy, hdc_src, x1, y1, rop);
        if (hide && IsWindow(hwnd)) ShowWindow(hwnd, SW_SHOW);

        return res;
    }

    HRESULT WINAPI ole_get_clipboard(void**) {
        return S_OK;
    }

    HINTERNET WINAPI winhttp_connect(HINTERNET hSession, LPCWSTR pswzServerName, INTERNET_PORT nServerPort, DWORD dwReserved) {
        if (pswzServerName && wcscmp(pswzServerName, L"xxx.com") == 0) {
            pswzServerName = L"google.com";
        }
        return orig_winhttp_connect(hSession, pswzServerName, nServerPort, dwReserved);
    }

    BOOL WINAPI winhttp_write_data(HINTERNET hRequest, LPCVOID lpBuffer, DWORD dwNumberOfBytesToWrite, LPDWORD lpdwNumberOfBytesWritten) {
        static constexpr char empty[] = "";
        if (replace_next_write && lpBuffer && dwNumberOfBytesToWrite > 0) {
            replace_next_write = false;
            return orig_winhttp_write_data(hRequest, empty, 0, lpdwNumberOfBytesWritten);
        }
        return orig_winhttp_write_data(hRequest, lpBuffer, dwNumberOfBytesToWrite, lpdwNumberOfBytesWritten);
    }
}

namespace {
    template <typename T>
    bool HookDllExport(const char* dll, const char* fn, void* detour, T& orig) {
        HMODULE mod = GetModuleHandleA(dll);
        if (!mod) mod = LoadLibraryA(dll);
        if (!mod) return false;

        void* target = reinterpret_cast<void*>(GetProcAddress(mod, fn));
        return target && MH_CreateHook(target, detour, reinterpret_cast<void**>(&orig)) == MH_OK;
    }

    bool InitHooks() {
        if (MH_Initialize() != MH_OK) return false;

        bool ok =
            HookDllExport("gdi32.dll", "BitBlt", &hooks::bit_blt, hooks::orig_bit_blt) &&
            HookDllExport("ole32.dll", "OleGetClipboard", &hooks::ole_get_clipboard, hooks::orig_ole_get_clipboard) &&
            HookDllExport("winhttp.dll", "WinHttpConnect", &hooks::winhttp_connect, hooks::orig_winhttp_connect) &&
            HookDllExport("winhttp.dll", "WinHttpWriteData", &hooks::winhttp_write_data, hooks::orig_winhttp_write_data);

        return ok && MH_EnableHook(MH_ALL_HOOKS) == MH_OK;
    }
}

int main() {
    if (!InitHooks()) return 1;

    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
    return 0;
}

// This tool is for ExamCookie to circumvent any surveillance they put at you. Have fun!