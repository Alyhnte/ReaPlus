/*
 * x64dbg / x32dbg loader plugin for the ReaPlus bridge.
 * Loads python3XX.dll from PYTHON_HOME_X64 / PYTHON_HOME_X86 (or PYTHON_HOME)
 * on a worker thread and runs x64dbg_mcp_bridge.py from the plugin directory.
 * No C runtime, only kernel32: see ../THIRD_PARTY_NOTICES.md for the build.
 */
#include <windows.h>

#define EXPORT __declspec(dllexport)
#define PATH_CHARS 1024

typedef struct {
    int pluginHandle;
    int sdkVersion;
    int pluginVersion;
    char pluginName[256];
} PLUG_INITSTRUCT;

static HINSTANCE g_self;
static int g_handle;
static wchar_t g_dir[PATH_CHARS];

static void append_w(wchar_t *to, const wchar_t *from) {
    lstrcpynW(to + lstrlenW(to), from, PATH_CHARS - lstrlenW(to));
}

static void log_line(const char *text) {
    wchar_t path[PATH_CHARS];
    lstrcpynW(path, g_dir, PATH_CHARS);
    append_w(path, L"\\mcp_loader_debug.log");
    HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                              OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD written;
    WriteFile(file, text, (DWORD)lstrlenA(text), &written, NULL);
    WriteFile(file, "\r\n", 2, &written, NULL);
    CloseHandle(file);
}

/* python312.dll rather than the python3.dll forwarder. */
static BOOL find_python(const wchar_t *home, wchar_t *out) {
    wchar_t pattern[PATH_CHARS];
    wchar_t best[MAX_PATH];
    WIN32_FIND_DATAW data;
    best[0] = 0;
    lstrcpynW(pattern, home, PATH_CHARS);
    append_w(pattern, L"\\python3*.dll");
    HANDLE find = FindFirstFileW(pattern, &data);
    if (find == INVALID_HANDLE_VALUE) return FALSE;
    do {
        if (lstrlenW(data.cFileName) > lstrlenW(best)) lstrcpynW(best, data.cFileName, MAX_PATH);
    } while (FindNextFileW(find, &data));
    FindClose(find);
    lstrcpynW(out, home, PATH_CHARS);
    append_w(out, L"\\");
    append_w(out, best);
    return TRUE;
}

static DWORD WINAPI run_bridge(LPVOID unused) {
    static wchar_t home[PATH_CHARS];
    static wchar_t dll[PATH_CHARS];
    static char dir_utf8[PATH_CHARS * 3];
    static char code[PATH_CHARS * 8];
    (void)unused;
#ifdef _WIN64
    const wchar_t *name = L"PYTHON_HOME_X64";
#else
    const wchar_t *name = L"PYTHON_HOME_X86";
#endif
    DWORD length = GetEnvironmentVariableW(name, home, PATH_CHARS);
    if (length == 0 || length >= PATH_CHARS) length = GetEnvironmentVariableW(L"PYTHON_HOME", home, PATH_CHARS);
    if (length == 0 || length >= PATH_CHARS) {
        log_line("loader: PYTHON_HOME_X64/X86 is not set; the bridge was not started");
        return 1;
    }
    if (!find_python(home, dll)) {
        log_line("loader: no python3*.dll under PYTHON_HOME");
        return 1;
    }
    HMODULE python = LoadLibraryExW(dll, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (python == NULL) {
        log_line("loader: python dll could not be loaded (bitness mismatch?)");
        return 1;
    }
    void(__cdecl * set_home)(const wchar_t *) = (void(__cdecl *)(const wchar_t *))(void *)GetProcAddress(python, "Py_SetPythonHome");
    void(__cdecl * initialize)(int) = (void(__cdecl *)(int))(void *)GetProcAddress(python, "Py_InitializeEx");
    int(__cdecl * run)(const char *) = (int(__cdecl *)(const char *))(void *)GetProcAddress(python, "PyRun_SimpleString");
    if (initialize == NULL || run == NULL) {
        log_line("loader: python dll lacks Py_InitializeEx / PyRun_SimpleString");
        return 1;
    }
    if (set_home != NULL) set_home(home);
    initialize(0);
    WideCharToMultiByte(CP_UTF8, 0, g_dir, -1, dir_utf8, sizeof(dir_utf8), NULL, NULL);
    for (char *p = dir_utf8; *p; p++)
        if (*p == '\\') *p = '/';
    wsprintfA(code, "import sys, runpy\nd = r'''%s'''\nsys.path.insert(0, d)\n", dir_utf8);
    run(code);
    wsprintfA(code,
              "try:\n    runpy.run_path(d + '/x64dbg_mcp_bridge.py', init_globals={'PLUGIN_HANDLE': %d}, run_name='__main__')\n"
              "except BaseException:\n    import traceback\n    open(d + '/mcp_loader_debug.log', 'a', encoding='utf-8').write(traceback.format_exc())\n",
              g_handle);
    log_line("loader: starting bridge");
    run(code);
    return 0;
}

EXPORT BOOL pluginit(PLUG_INITSTRUCT *info) {
    info->sdkVersion = 1;
    info->pluginVersion = 1;
    lstrcpynA(info->pluginName, "reaplus_bridge", sizeof(info->pluginName));
    g_handle = info->pluginHandle;
    DWORD length = GetModuleFileNameW(g_self, g_dir, PATH_CHARS);
    while (length > 0 && g_dir[length - 1] != L'\\') length--;
    if (length > 0) g_dir[length - 1] = 0;
    wchar_t port[16];
    /* A debugger opened by hand has no bridge to start. */
    if (GetEnvironmentVariableW(L"BRIDGE_PORT", port, 16) == 0) return TRUE;
    HANDLE thread = CreateThread(NULL, 8 * 1024 * 1024, run_bridge, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (thread != NULL) CloseHandle(thread);
    return TRUE;
}

EXPORT void plugsetup(void *setup) { (void)setup; }

EXPORT BOOL plugstop(void) { return TRUE; }

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) g_self = instance;
    return TRUE;
}
