// Programa de console Win32 PE32 real (Fase 5): exercita kernel32.dll HLE (CreateFileA com C:\...,
// ReadFile, WriteFile stdout/arquivo, HeapAlloc/Free, CreateThread, CreateEventA, WaitForSingleObject, ExitProcess)
#include <stdint.h>

typedef uint32_t DWORD;
typedef uint32_t HANDLE;
typedef int32_t  BOOL;

#define WINAPI __attribute__((stdcall))
#define IMPORT __declspec(dllimport)

IMPORT HANDLE WINAPI GetStdHandle(DWORD nStdHandle);
IMPORT BOOL   WINAPI WriteFile(HANDLE hFile, const void* lpBuffer, DWORD nNumberOfBytesToWrite, DWORD* lpNumberOfBytesWritten, void* lpOverlapped);
IMPORT BOOL   WINAPI ReadFile(HANDLE hFile, void* lpBuffer, DWORD nNumberOfBytesToRead, DWORD* lpNumberOfBytesRead, void* lpOverlapped);
IMPORT HANDLE WINAPI CreateFileA(const char* lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, void* lpSec, DWORD dwCreationDisp, DWORD dwFlags, HANDLE hTemplate);
IMPORT BOOL   WINAPI CloseHandle(HANDLE hObject);
IMPORT HANDLE WINAPI GetProcessHeap(void);
IMPORT void*  WINAPI HeapAlloc(HANDLE hHeap, DWORD dwFlags, DWORD dwBytes);
IMPORT BOOL   WINAPI HeapFree(HANDLE hHeap, DWORD dwFlags, void* lpMem);
IMPORT HANDLE WINAPI CreateEventA(void* lpSec, BOOL bManualReset, BOOL bInitialState, const char* lpName);
IMPORT BOOL   WINAPI SetEvent(HANDLE hEvent);
IMPORT HANDLE WINAPI CreateThread(void* lpSec, DWORD dwStackSize, DWORD (WINAPI *lpStartAddress)(void*), void* lpParam, DWORD dwFlags, DWORD* lpThreadId);
IMPORT DWORD  WINAPI WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds);
IMPORT void   WINAPI ExitProcess(DWORD uExitCode);

struct WorkerArgs {
    HANDLE done_event;
    uint32_t input;
    uint32_t output;
};

static DWORD WINAPI worker_thread_proc(void* param) {
    struct WorkerArgs* a = (struct WorkerArgs*)param;
    a->output = (a->input * 7u) + 123u;
    SetEvent(a->done_event);
    return 0;
}

static void write_stdout(const char* msg, DWORD len) {
    HANDLE out = GetStdHandle((DWORD)-11);
    DWORD written = 0;
    WriteFile(out, msg, len, &written, 0);
}

void WINAPI console_main(void) {
    write_stdout("[GUEST-WIN32] Ola do programa PE32 Win32 recompilado pelo DFDRecomp!\n", 69);

    // 1. Testa HeapAlloc/HeapFree
    HANDLE heap = GetProcessHeap();
    char* buf = (char*)HeapAlloc(heap, 0x08u, 128u);
    if (!buf) { ExitProcess(1); return; }

    // 2. Testa redirecionamento de caminho C:\... -> DFD_GAME_DIR
    const char* path = "C:\\dfd_teste\\hello.txt";
    HANDLE wf = CreateFileA(path, 0x40000000u, 0, 0, 2u /*CREATE_ALWAYS*/, 0, 0);
    if (wf == 0xFFFFFFFFu) { ExitProcess(2); return; }
    DWORD nw = 0;
    WriteFile(wf, "DFDRecomp_OK", 12, &nw, 0);
    CloseHandle(wf);

    HANDLE rf = CreateFileA(path, 0x80000000u, 0, 0, 3u /*OPEN_EXISTING*/, 0, 0);
    if (rf == 0xFFFFFFFFu) { ExitProcess(3); return; }
    DWORD nr = 0;
    ReadFile(rf, buf, 12, &nr, 0);
    CloseHandle(rf);
    if (nr != 12 || buf[0] != 'D' || buf[11] != 'K') { ExitProcess(4); return; }

    // 3. Testa CreateThread + CreateEventA + WaitForSingleObject
    struct WorkerArgs args;
    args.done_event = CreateEventA(0, 1, 0, 0);
    args.input = 100u;
    args.output = 0u;
    DWORD tid = 0;
    HANDLE th = CreateThread(0, 0, worker_thread_proc, &args, 0, &tid);
    if (!th) { ExitProcess(5); return; }
    if (WaitForSingleObject(args.done_event, 5000u) != 0u) { ExitProcess(6); return; }
    WaitForSingleObject(th, 5000u);
    CloseHandle(th);
    CloseHandle(args.done_event);

    HeapFree(heap, 0, buf);

    if (args.output != 823u) { ExitProcess(7); return; }
    write_stdout("[GUEST-WIN32] Arquivo C:\\ redirecionado, Heap e Thread+Event validados!\n", 72);
    ExitProcess(0);
}
