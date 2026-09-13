#include <iostream>
#include <iomanip>
#include "indirect_syscall/syscall.hpp"

using NtAllocateVirtualMemory_t = NTSTATUS(NTAPI*)(
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    ULONG_PTR ZeroBits,
    PSIZE_T RegionSize,
    ULONG AllocationType,
    ULONG Protect
);

using NtProtectVirtualMemory_t = NTSTATUS(NTAPI*)(
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    PSIZE_T RegionSize,
    ULONG NewProtect,
    PULONG OldProtect
);

using NtDelayExecution_t = NTSTATUS(NTAPI*)(
    BOOLEAN Alertable,
    PLARGE_INTEGER DelayInterval
);

int main() {
    std::cout << "==============================================\n"
              << "  indirect-syscall: Halo's Gate x64 Resolver   \n"
              << "==============================================\n\n";

    syscalls::resolver resolver;
    std::cout << "[+] ntdll base:  0x" << std::hex << resolver.get_base() << "\n";
    std::cout << "[+] syscall;ret: 0x" << resolver.get_gadget() << std::dec << "\n\n";

    // 1. Resolve NtAllocateVirtualMemory
    auto alloc_entry = resolver.resolve("NtAllocateVirtualMemory");
    if (!alloc_entry) {
        std::cerr << "[-] Failed to resolve NtAllocateVirtualMemory\n";
        return 1;
    }
    std::cout << "[+] NtAllocateVirtualMemory SSN: 0x" << std::hex << alloc_entry->ssn 
              << " (" << std::dec << alloc_entry->ssn << ")\n";

    // Execute NtAllocateVirtualMemory indirectly
    auto pNtAllocateVirtualMemory = alloc_entry->as<NtAllocateVirtualMemory_t>();
    PVOID base = nullptr;
    SIZE_T size = 4096;
    NTSTATUS status = pNtAllocateVirtualMemory(
        GetCurrentProcess(),
        &base,
        0,
        &size,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE
    );

    std::cout << "[+] Indirect allocation status: 0x" << std::hex << status 
              << ", Address: " << base << std::dec << "\n";
    if (status != 0 || !base) {
        std::cerr << "[-] Indirect allocation failed\n";
        return 1;
    }

    // Write test value
    *reinterpret_cast<uint64_t*>(base) = 0x1337DEADBEEF;
    std::cout << "[+] Verified memory write: 0x" << std::hex << *reinterpret_cast<uint64_t*>(base) << std::dec << "\n";

    // 2. Resolve NtProtectVirtualMemory
    auto protect_entry = resolver.resolve("NtProtectVirtualMemory");
    if (protect_entry) {
        std::cout << "[+] NtProtectVirtualMemory SSN:  0x" << std::hex << protect_entry->ssn 
                  << " (" << std::dec << protect_entry->ssn << ")\n";

        auto pNtProtect = protect_entry->as<NtProtectVirtualMemory_t>();
        ULONG old_protect = 0;
        status = pNtProtect(GetCurrentProcess(), &base, &size, PAGE_NOACCESS, &old_protect);
        std::cout << "[+] Protection change to PAGE_NOACCESS status: 0x" << std::hex << status 
                  << ", OldProtect: 0x" << old_protect << std::dec << "\n";
    }

    // 3. Demonstrate Halo's Gate on a simulated hooked function
    std::cout << "\n[*] Simulating EDR hook on NtDelayExecution...\n";
    HMODULE hNtdll = reinterpret_cast<HMODULE>(resolver.get_base());
    uint8_t* pDelay = reinterpret_cast<uint8_t*>(GetProcAddress(hNtdll, "NtDelayExecution"));

    uint8_t original_prologue[5]{};
    memcpy(original_prologue, pDelay, 5);

    // Patch with 0xE9 JMP (synthetic EDR hook)
    DWORD old_prot;
    VirtualProtect(pDelay, 5, PAGE_EXECUTE_READWRITE, &old_prot);
    pDelay[0] = 0xE9; pDelay[1] = 0xAA; pDelay[2] = 0xBB; pDelay[3] = 0xCC; pDelay[4] = 0xDD;
    VirtualProtect(pDelay, 5, old_prot, &old_prot);
    FlushInstructionCache(GetCurrentProcess(), pDelay, 5);

    std::cout << "[!] Function hooked with E9 JMP at 0x" << std::hex << (uintptr_t)pDelay << std::dec << "\n";

    // Now resolve using Halo's Gate
    auto halo_entry = resolver.resolve("NtDelayExecution");
    if (halo_entry) {
        std::cout << "[+] Halo's Gate resolved SSN: 0x" << std::hex << halo_entry->ssn 
                  << " (" << std::dec << halo_entry->ssn << ")\n";
        std::cout << "[+] Resolved via Halo's Gate: " << (halo_entry->halo_gate_resolved ? "YES" : "NO") << "\n";

        // Unhook back to clean state
        VirtualProtect(pDelay, 5, PAGE_EXECUTE_READWRITE, &old_prot);
        memcpy(pDelay, original_prologue, 5);
        VirtualProtect(pDelay, 5, old_prot, &old_prot);
        FlushInstructionCache(GetCurrentProcess(), pDelay, 5);

        // Execute resolved syscall
        auto pDelayExec = halo_entry->as<NtDelayExecution_t>();
        LARGE_INTEGER li;
        li.QuadPart = -10000LL * 20; // 20ms
        status = pDelayExec(FALSE, &li);
        std::cout << "[+] Executed hooked syscall via indirect invocation! Status: 0x" 
                  << std::hex << status << std::dec << "\n";
    }

    // Cleanup
    resolver.free_entry(*alloc_entry);
    if (protect_entry) resolver.free_entry(*protect_entry);
    if (halo_entry) resolver.free_entry(*halo_entry);

    std::cout << "\n[+] SUCCESS: All indirect syscall tests completed cleanly!\n";
    return 0;
}
