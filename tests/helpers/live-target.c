// Deterministic live target for the debugger tests: prints its addresses, then
// calls tick() + Sleep(50) forever and increments g_value. A second thread sleeps.
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
volatile int g_value = 1337;
volatile int *g_ptr = &g_value;
char g_marker[] = "REA_LIVE_MARKER_XYZZY";
volatile unsigned long long g_counter = 0;
volatile float g_float = 1.5f;
__attribute__((noinline)) int tick(int i){ g_counter++; return i + (int)GetTickCount(); }
static DWORD WINAPI worker(LPVOID p){ for(;;){ Sleep(200); } return 0; }
int main(int argc, char **argv){
  volatile int *heap = (volatile int*)malloc(4); *heap = 424242;
  CreateThread(0,0,worker,0,0,0);
  printf("{\"pid\":%lu,\"value\":\"0x%llx\",\"ptr\":\"0x%llx\",\"heap\":\"0x%llx\",\"marker\":\"0x%llx\",\"tick\":\"0x%llx\",\"counter\":\"0x%llx\",\"float\":\"0x%llx\",\"sleep\":\"0x%llx\",\"gtc\":\"0x%llx\",\"argc\":%d}\n",
    GetCurrentProcessId(), (unsigned long long)&g_value,(unsigned long long)&g_ptr,(unsigned long long)heap,(unsigned long long)g_marker,(unsigned long long)&tick,(unsigned long long)&g_counter,(unsigned long long)&g_float,
    (unsigned long long)GetProcAddress(GetModuleHandleA("kernel32.dll"),"Sleep"),(unsigned long long)GetProcAddress(GetModuleHandleA("kernel32.dll"),"GetTickCount"),argc);
  fflush(stdout);
  int i=0; for(;;){ i=tick(i); Sleep(50); g_value++; }
}
