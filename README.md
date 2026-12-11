# indirect-syscall

header-only x64 indirect syscall resolver with halo's gate fallback in c++17.

locates `ntdll.dll` through the peb loader list, resolves export stubs with compile-time fnv-1a hashes, extracts the syscall number (ssn) directly or from neighboring 32-byte stubs when a prologue is patched, and jumps to an existing `syscall; ret` sequence inside `ntdll.dll`.

### usage

```cpp
#include <indirect_syscall/syscall.hpp>
#include <iostream>

using NtDelayExecution_t = NTSTATUS(NTAPI*)(BOOLEAN, PLARGE_INTEGER);

int main() {
    syscalls::resolver resolver;

    auto entry = resolver.resolve("NtDelayExecution");
    if (!entry) return 1;

    std::cout << "ssn: 0x" << std::hex << entry->ssn << '\n';

    auto fn = entry->as<NtDelayExecution_t>();
    LARGE_INTEGER li{};
    li.QuadPart = -10000LL * 100; // 100ms
    fn(FALSE, &li);

    resolver.free_entry(*entry);
    return 0;
}
```

### how it resolves

- walks `PEB->Ldr->InMemoryOrderModuleList` for `ntdll.dll` without calling `GetModuleHandle` or `LoadLibrary`.
- checks standard stub bytes (`4c 8b d1 b8 <ssn>`); if the prologue starts with a jump/patch, walks adjacent stubs at +/-32-byte offsets (`halo's gate`) to recover the ssn.
- builds a small invoker thunk (`mov r10, rcx; mov eax, ssn; mov r11, gadget; jmp r11`) targeting a clean `syscall; ret` inside `ntdll.dll`'s `.text`.

### build

```bash
cmake -B build
cmake --build build --config Release
```

### notes

- x64 windows only; assumes standard 32-byte stub spacing in `ntdll.dll`.
- remember to release generated thunks via `resolver.free_entry(entry)` when done.

### license

mit
