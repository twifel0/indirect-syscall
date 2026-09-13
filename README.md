# indirect-syscall

lightweight x64 indirect syscall resolver with halo's gate algorithm in c++17.

bypasses user-mode edr / av hooks on ntdll system calls by dynamically extracting system service numbers (ssn), walking neighboring stubs if hooked (halo's gate), and executing kernel transitions via clean `syscall; ret` gadgets inside ntdll.

### features

- **peb module lookup**: resolves `ntdll.dll` base without calling `GetModuleHandle` or `LoadLibrary`.
- **compile-time hashing**: export table resolution using constexpr fnv-1a hashing (zero plain-text api strings in `.rdata`).
- **halo's gate algorithm**: if a target syscall stub is hooked with an inline `jmp`, scans neighboring stubs (`+/- 32` bytes) to reliably compute the original ssn.
- **indirect invocation**: redirects execution through a clean `syscall; ret` instruction located inside `ntdll.dll`, ensuring rip and the call stack remain inside ntdll during kernel transitions.
- **header-only**: zero third-party dependencies, modern c++17.

### how it works

1. **hook detection**: standard x64 syscall stubs in ntdll follow this pattern:
   ```x86asm
   mov r10, rcx
   mov eax, <SSN>
   syscall
   ret
   ```
   when an edr hooks the function, it replaces the prologue with a `jmp <edr_handler>`.
2. **halo's gate**: syscall stubs in ntdll are organized sequentially at 32-byte intervals. halo's gate traverses adjacent stubs:
   $$\text{SSN}_{\text{hooked}} = \text{SSN}_{\text{neighbor}} \mp \text{step}$$
3. **indirect execution**: constructs a small callable invoker:
   ```x86asm
   mov r10, rcx
   mov eax, <SSN>
   mov r11, <ntdll_syscall_ret_gadget>
   jmp r11
   ```

### usage

```cpp
#include <indirect_syscall/syscall.hpp>
#include <iostream>

using NtDelayExecution_t = NTSTATUS(NTAPI*)(BOOLEAN, PLARGE_INTEGER);

int main() {
    syscalls::resolver resolver;

    // resolve ssn (with automatic halo's gate fallback if hooked)
    auto entry = resolver.resolve("NtDelayExecution");
    if (!entry) return 1;

    std::cout << "ssn: 0x" << std::hex << entry->ssn << '\n';

    // invoke indirectly
    auto pNtDelayExecution = entry->as<NtDelayExecution_t>();
    LARGE_INTEGER li;
    li.QuadPart = -10000LL * 100; // 100ms
    pNtDelayExecution(FALSE, &li);

    resolver.free_entry(*entry);
    return 0;
}
```

### build

```bash
cmake -B build
cmake --build build --config Release
```

### license

mit
