#pragma once

#include <cstdint>
#include <string_view>
#include <optional>
#include <vector>
#include <cstring>

#if defined(_WIN32) || defined(_WIN64)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winternl.h>
#endif

namespace syscalls {

    // Compile-time FNV-1a 32-bit hash
    constexpr uint32_t hash(std::string_view str) {
        uint32_t val = 0x811c9dc5;
        for (char c : str) {
            val ^= static_cast<uint8_t>(c);
            val *= 0x01000193;
        }
        return val;
    }

    namespace detail {

        inline uintptr_t get_ntdll_base() {
#if defined(_WIN64)
            auto* peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
            auto* ldr = peb->Ldr;
            auto* head = &ldr->InMemoryOrderModuleList;
            auto* curr = head->Flink;

            while (curr != head) {
                auto* entry = CONTAINING_RECORD(curr, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
                if (entry->FullDllName.Buffer != nullptr) {
                    wchar_t* name = entry->FullDllName.Buffer;
                    size_t len = entry->FullDllName.Length / sizeof(wchar_t);
                    
                    // Look for ntdll.dll
                    if (len >= 9) {
                        const wchar_t* p = name + len - 9;
                        if ((p[0] == L'n' || p[0] == L'N') &&
                            (p[1] == L't' || p[1] == L'T') &&
                            (p[2] == L'd' || p[2] == L'D') &&
                            (p[3] == L'l' || p[3] == L'L') &&
                            (p[4] == L'l' || p[4] == L'L') &&
                            p[5] == L'.' &&
                            (p[6] == L'd' || p[6] == L'D') &&
                            (p[7] == L'l' || p[7] == L'L') &&
                            (p[8] == L'l' || p[8] == L'L')) {
                            return reinterpret_cast<uintptr_t>(entry->DllBase);
                        }
                    }
                }
                curr = curr->Flink;
            }
#endif
            return reinterpret_cast<uintptr_t>(GetModuleHandleA("ntdll.dll"));
        }

        inline uintptr_t find_syscall_ret_gadget(uintptr_t ntdll_base) {
            if (!ntdll_base) return 0;
            auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(ntdll_base);
            auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(ntdll_base + dos->e_lfanew);
            auto* sec = IMAGE_FIRST_SECTION(nt);

            for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                if (std::memcmp(sec[i].Name, ".text", 5) == 0) {
                    const uint8_t* text = reinterpret_cast<const uint8_t*>(ntdll_base + sec[i].VirtualAddress);
                    size_t size = sec[i].Misc.VirtualSize;
                    for (size_t j = 0; j < size - 2; ++j) {
                        if (text[j] == 0x0F && text[j + 1] == 0x05 && text[j + 2] == 0xC3) {
                            return reinterpret_cast<uintptr_t>(text + j);
                        }
                    }
                }
            }
            return 0;
        }

        inline void* get_export_by_hash(uintptr_t module_base, uint32_t target_hash) {
            if (!module_base) return nullptr;
            auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(module_base);
            auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(module_base + dos->e_lfanew);
            auto& exp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (exp_dir.Size == 0) return nullptr;

            auto* exp = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(module_base + exp_dir.VirtualAddress);
            auto* funcs = reinterpret_cast<const uint32_t*>(module_base + exp->AddressOfFunctions);
            auto* names = reinterpret_cast<const uint32_t*>(module_base + exp->AddressOfNames);
            auto* ords = reinterpret_cast<const uint16_t*>(module_base + exp->AddressOfNameOrdinals);

            for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
                const char* fname = reinterpret_cast<const char*>(module_base + names[i]);
                if (hash(fname) == target_hash) {
                    uint16_t ord = ords[i];
                    return reinterpret_cast<void*>(module_base + funcs[ord]);
                }
            }
            return nullptr;
        }

        inline bool is_clean_stub(const uint8_t* p) {
            return (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8);
        }

        inline uint32_t get_stub_ssn(const uint8_t* p) {
            return *reinterpret_cast<const uint32_t*>(p + 4);
        }

    } // namespace detail

    struct syscall_entry {
        uint32_t ssn = 0;
        uintptr_t gadget = 0;
        void* stub = nullptr;
        bool halo_gate_resolved = false;

        template <typename Fn>
        Fn as() const {
            return reinterpret_cast<Fn>(stub);
        }
    };

    class resolver {
    private:
        uintptr_t ntdll_base_ = 0;
        uintptr_t gadget_ = 0;

    public:
        resolver() {
            ntdll_base_ = detail::get_ntdll_base();
            gadget_ = detail::find_syscall_ret_gadget(ntdll_base_);
        }

        uintptr_t get_gadget() const { return gadget_; }
        uintptr_t get_base() const { return ntdll_base_; }

        // Resolve SSN using direct read or Halo's Gate neighbor scanning
        std::optional<syscall_entry> resolve(uint32_t func_hash) {
            void* export_ptr = detail::get_export_by_hash(ntdll_base_, func_hash);
            if (!export_ptr || !gadget_) return std::nullopt;

            const uint8_t* p = reinterpret_cast<const uint8_t*>(export_ptr);
            uint32_t ssn = 0;
            bool halo = false;

            // Direct check
            if (detail::is_clean_stub(p)) {
                ssn = detail::get_stub_ssn(p);
            } else {
                // Hook detected! Apply Halo's Gate (scan neighboring 32-byte stubs)
                halo = true;
                constexpr int max_search = 32;
                bool found = false;

                for (int step = 1; step <= max_search; ++step) {
                    // Check down (+step)
                    const uint8_t* down = p + (step * 32);
                    if (detail::is_clean_stub(down)) {
                        ssn = detail::get_stub_ssn(down) - step;
                        found = true;
                        break;
                    }
                    // Check up (-step)
                    const uint8_t* up = p - (step * 32);
                    if (detail::is_clean_stub(up)) {
                        ssn = detail::get_stub_ssn(up) + step;
                        found = true;
                        break;
                    }
                }
                if (!found) return std::nullopt;
            }

            // Create 21-byte indirect syscall invoker stub
            // 4C 8B D1                       mov r10, rcx
            // B8 <ssn>                       mov eax, ssn
            // 49 BB <gadget_addr_8_bytes>    mov r11, gadget
            // 41 FF E3                       jmp r11
            uint8_t* stub = reinterpret_cast<uint8_t*>(
                VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
            );
            if (!stub) return std::nullopt;

            stub[0] = 0x4C; stub[1] = 0x8B; stub[2] = 0xD1;
            stub[3] = 0xB8; *reinterpret_cast<uint32_t*>(stub + 4) = ssn;
            stub[8] = 0x49; stub[9] = 0xBB; *reinterpret_cast<uintptr_t*>(stub + 10) = gadget_;
            stub[18] = 0x41; stub[19] = 0xFF; stub[20] = 0xE3;

            FlushInstructionCache(GetCurrentProcess(), stub, 64);

            syscall_entry entry;
            entry.ssn = ssn;
            entry.gadget = gadget_;
            entry.stub = stub;
            entry.halo_gate_resolved = halo;
            return entry;
        }

        std::optional<syscall_entry> resolve(std::string_view name) {
            return resolve(hash(name));
        }

        void free_entry(syscall_entry& entry) {
            if (entry.stub) {
                VirtualFree(entry.stub, 0, MEM_RELEASE);
                entry.stub = nullptr;
            }
        }
    };

} // namespace syscalls
