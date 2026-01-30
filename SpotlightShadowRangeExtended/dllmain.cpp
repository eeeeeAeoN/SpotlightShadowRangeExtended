#include <windows.h>

void WriteToMemory(DWORD_PTR address, const char* bytes, size_t size)
{

    DWORD_PTR baseAddress = (DWORD_PTR)GetModuleHandle(NULL);
    if (baseAddress == 0) return;

    DWORD_PTR patchAddress = baseAddress + address;

    DWORD oldProtect;
    if (!VirtualProtect((LPVOID)patchAddress, size, PAGE_EXECUTE_READWRITE, &oldProtect))
    {
        return;
    }

    memcpy((LPVOID)patchAddress, bytes, size);

    VirtualProtect((LPVOID)patchAddress, size, oldProtect, &oldProtect);
}


BOOL APIENTRY DllMain(HMODULE hModule,
    DWORD  ul_reason_for_call,
    LPVOID lpReserved)
{
    if (ul_reason_for_call == DLL_PROCESS_ATTACH)
    {

        const char patch_bytes[] = {
            (char)0xD8,
            (char)0x05,
            (char)0x5C,
            (char)0xA1,
            (char)0x25
        };
        WriteToMemory(0x747E1E, patch_bytes, sizeof(patch_bytes));
    }

    return TRUE;
}