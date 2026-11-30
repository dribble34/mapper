// memwatch.cpp - in-process loader / unpacker monitor (x64 only)
//
// Loads the DLLs listed in dlls.txt into this process and watches what they do.
//
//   event layer : ntdll syscall-stub hooks (alloc / protect / free / map / unmap / thread /
//                 remote write) + LdrRegisterDllNotification. Every event gets an "origin":
//                 the first return address on the stack that isn't Windows or this exe.
//   scan layer  : one VAD walk per tick covering MEM_PRIVATE, MEM_MAPPED and MEM_IMAGE.
//                 Unbacked exec memory is scored (PE header, wiped header, module-pointer
//                 density, image-like protection layout, thread starts, stack return
//                 addresses, registered unwind tables, API-hash constants, content changes).
//                 Images are cross-checked VAD vs all three PEB loader lists, SizeOfImage
//                 (LDR vs header vs VAD), LDR entry point, mapped file vs LDR path, wiped
//                 headers, protection-layout changes, and exec sections vs the file on disk
//                 (relocations applied) for stomping / inline hooks.
//                 Heap / RW memory is scanned for raw PE buffers (decrypted payloads).
//   dump layer  : 'd' dumps pending findings, 'a' toggles auto-dump, tracked exec memory is
//                 dumped right before it gets freed/unmapped, wiped headers are restored from
//                 a cache, image-layout dumps get their section table realigned for IDA.
//   hdr journal : every PE header found in non-module memory (manual maps, before the wipe) is
//                 written to dumps\headers\ right away, with ImageBase / SizeOfImage / entry /
//                 sections / data dirs in index.csv, so wiped dumps can be rebuilt later. A 1 ms
//                 watcher thread polls tracked exec allocations to win the race against the wipe.
//
// MSVC : cl /std:c++17 /O2 /EHsc memwatch.cpp
// MinGW: x86_64-w64-mingw32-g++ -std=c++17 -O2 memwatch.cpp -o memwatch.exe -lpsapi -static
//
// args : --nohooks  --verbose  --autodump  --interval=<ms>  --list=<file>
//
// Don't build with /guard:cf: the detours call trampolines that live in private memory.

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <conio.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#pragma comment(lib, "psapi.lib")

static_assert(sizeof(void*) == 8, "x64 only: the syscall-stub hooks and PEB/LDR offsets assume x64");

using ull = unsigned long long;

// ============================================================================
// config
// ============================================================================
namespace cfg {
static const char* kSearchDir =
    "C:\\Program Files (x86)\\Steam\\steamapps\\common\\Counter-Strike Global Offensive\\game\\bin\\win64";
static int kIntervalMs = 500;                     // scan tick
constexpr int         kEventPollMs      = 25;     // event drain cadence
constexpr int         kDeepEvery        = 6;      // deep scan (disk diff, raw PE, api hashes) every N ticks
constexpr std::size_t kMinIatHits       = 8;      // module pointers in an unbacked alloc
constexpr std::size_t kHighIatHits      = 32;
constexpr std::size_t kMaxPtrScan       = 4u << 20;
constexpr std::size_t kMaxHashScan      = 16u << 20;
constexpr std::size_t kMaxApiHashScan   = 4u << 20;
constexpr std::size_t kRawScanTotal     = 512u << 20;
constexpr std::size_t kRawScanRegionMax = 256u << 20;
constexpr int         kReportScore      = 50;
constexpr int         kInstantScore     = 80;
constexpr int         kPersistTicks     = 2;
constexpr int         kRescoreDelta     = 20;     // re-report when score climbs this much
constexpr std::size_t kStompMinDiff     = 32;     // bytes differing from disk before it's a "patch"
constexpr long long   kPrivDeltaWarn    = 16ll << 20;
constexpr std::size_t kOriginScanBytes  = 0x3000; // how far up the stack to look for the caller
constexpr std::size_t kMaxStackScan     = 512u << 10;
constexpr std::size_t kMaxDumpSize      = 1ull << 30;
constexpr int         kHdrPollMs        = 1;      // header watcher cadence (high-res timer)
constexpr int         kMaxHdrRevs       = 8;      // header revisions journaled per base
static bool kVerbose = false;
static bool kHooks   = true;
}  // namespace cfg

static std::atomic<bool> g_running{true};
static std::atomic<bool> g_autoDump{false};
static std::atomic<bool> g_dumpOnFree{true};
static std::atomic<bool> g_forceDeep{false};
static std::atomic<bool> g_wantList{false};
static std::atomic<bool> g_hooksLive{false};

// ============================================================================
// logging / string utils
// ============================================================================
static std::mutex g_logMx;
static std::ofstream g_logFile;

static void Log(const std::string& s) {
    std::lock_guard<std::mutex> lk(g_logMx);
    std::fwrite(s.data(), 1, s.size(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
    if (g_logFile.is_open()) {
        g_logFile << s << '\n';
        g_logFile.flush();
    }
}

static std::string Fmt(const char* f, ...) {
    char buf[4096];
    va_list ap;
    va_start(ap, f);
    std::vsnprintf(buf, sizeof(buf), f, ap);
    va_end(ap);
    return buf;
}

static std::string Hex(uintptr_t v) { return Fmt("0x%llX", (ull)v); }

static std::string Narrow(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static std::wstring Widen(const std::string& s) {
    if (s.empty()) return {};
    UINT cp = CP_UTF8;
    int n = MultiByteToWideChar(cp, MB_ERR_INVALID_CHARS, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) { cp = CP_ACP; n = MultiByteToWideChar(cp, 0, s.data(), (int)s.size(), nullptr, 0); }
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(cp, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

static std::wstring LowerW(std::wstring s) {
    for (auto& c : s) c = (wchar_t)std::towlower(c);
    return s;
}

static std::wstring FileNameW(const std::wstring& p) {
    auto k = p.find_last_of(L"\\/");
    return k == std::wstring::npos ? p : p.substr(k + 1);
}

static std::wstring StripNtPrefix(std::wstring p) {
    if (p.rfind(L"\\\\?\\", 0) == 0 || p.rfind(L"\\??\\", 0) == 0) p = p.substr(4);
    return p;
}

// ============================================================================
// memory helpers
// ============================================================================
static bool IsExec(DWORD p) { return (p & 0xF0) != 0; }
static bool IsReadable(DWORD p) {
    if (p == 0 || (p & (PAGE_NOACCESS | PAGE_GUARD))) return false;
    return (p & 0xFF) != PAGE_EXECUTE;
}
static bool IsRwx(DWORD p) { return (p & (PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0; }

static const char* ProtStr(DWORD p) {
    switch (p & 0xFF) {
        case PAGE_NOACCESS:          return "---";
        case PAGE_READONLY:          return "R--";
        case PAGE_READWRITE:         return "RW-";
        case PAGE_WRITECOPY:         return "RC-";
        case PAGE_EXECUTE:           return "--X";
        case PAGE_EXECUTE_READ:      return "R-X";
        case PAGE_EXECUTE_READWRITE: return "RWX";
        case PAGE_EXECUTE_WRITECOPY: return "RCX";
        default:                     return "???";
    }
}

static bool ReadMem(uintptr_t a, void* out, std::size_t n, std::size_t* got = nullptr) {
    SIZE_T g = 0;
    BOOL ok = ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(a), out, n, &g);
    if (got) *got = g;
    return ok && g == n;
}
template <class T> static bool Rd(uintptr_t a, T& v) { return ReadMem(a, &v, sizeof(T)); }

using Range = std::pair<uintptr_t, uintptr_t>;
static bool InRanges(const std::vector<Range>& r, uintptr_t v, std::size_t* idx = nullptr) {
    auto it = std::upper_bound(r.begin(), r.end(), v, [](uintptr_t val, const Range& x) { return val < x.first; });
    if (it == r.begin()) return false;
    --it;
    if (v >= it->first && v < it->second) {
        if (idx) *idx = (std::size_t)(it - r.begin());
        return true;
    }
    return false;
}

// "Own" allocations (trampolines, scratch, our thread stacks) are never reported.
static std::mutex g_ownMx;
static std::set<uintptr_t> g_own;
static void AddOwn(uintptr_t b) { std::lock_guard<std::mutex> lk(g_ownMx); g_own.insert(b); }
static void RemoveOwn(uintptr_t b) { std::lock_guard<std::mutex> lk(g_ownMx); g_own.erase(b); }
static bool IsOwn(uintptr_t b) { std::lock_guard<std::mutex> lk(g_ownMx); return g_own.count(b) != 0; }
// our own threads: skipped by the thread scan
static std::set<DWORD> g_internalTids;  // filled before the monitor starts reading it
static std::mutex g_tidMx;
static void RegisterOwnStack() {
    MEMORY_BASIC_INFORMATION mbi{};
    volatile int local = 0;
    if (VirtualQuery(const_cast<int*>(&local), &mbi, sizeof(mbi))) AddOwn(reinterpret_cast<uintptr_t>(mbi.AllocationBase));
}

// VirtualAlloc-backed buffer: holds copies of PE bytes without leaving stale MZs in the heap
// (which the raw-PE scanner would otherwise find and report as our own false positive).
struct OwnBuf {
    BYTE* p = nullptr;
    std::size_t n = 0;
    explicit OwnBuf(std::size_t sz) : n(sz) {
        p = static_cast<BYTE*>(VirtualAlloc(nullptr, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (p) AddOwn(reinterpret_cast<uintptr_t>(p));
    }
    ~OwnBuf() {
        if (p) { RemoveOwn(reinterpret_cast<uintptr_t>(p)); VirtualFree(p, 0, MEM_RELEASE); }
    }
    OwnBuf(const OwnBuf&) = delete;
    OwnBuf& operator=(const OwnBuf&) = delete;
};

constexpr std::size_t kScratch = 1u << 20;
static BYTE* g_scratch = nullptr;  // monitor thread only

static uint64_t Hash64(const BYTE* p, std::size_t n, uint64_t h) {
    std::size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t w;
        std::memcpy(&w, p + i, 8);
        h ^= w;
        h *= 0xff51afd7ed558ccdull;
        h ^= h >> 32;
    }
    for (; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ull; }
    return h;
}

static double Entropy(const BYTE* p, std::size_t n) {
    if (!n) return 0.0;
    std::size_t c[256] = {};
    for (std::size_t i = 0; i < n; ++i) ++c[p[i]];
    double e = 0.0;
    for (std::size_t k = 0; k < 256; ++k)
        if (c[k]) { double q = (double)c[k] / (double)n; e -= q * std::log2(q); }
    return e;
}

// ============================================================================
// PE parsing
// ============================================================================
struct PeInfo {
    bool ok = false, is64 = false;
    std::size_t lfanew = 0, optOff = 0, secOff = 0;
    WORD machine = 0, nsec = 0;
    DWORD sizeOfImage = 0, sizeOfHeaders = 0, entryRva = 0, timeStamp = 0, fileAlign = 0, sectAlign = 0;
    WORD characteristics = 0, dllChars = 0, subsystem = 0;
    uint64_t imageBase = 0;
    IMAGE_DATA_DIRECTORY dirs[16] = {};
    std::vector<IMAGE_SECTION_HEADER> secs;
};

static bool ParsePe(const BYTE* b, std::size_t n, PeInfo& pi, bool strict) {
    pi = PeInfo{};
    if (n < 0x40 || b[0] != 'M' || b[1] != 'Z') return false;
    LONG lf;
    std::memcpy(&lf, b + 0x3C, 4);
    if (lf < 0x40 || (std::size_t)lf + 4 + sizeof(IMAGE_FILE_HEADER) > n) return false;
    if (std::memcmp(b + lf, "PE\0\0", 4) != 0) return false;
    IMAGE_FILE_HEADER fh;
    std::memcpy(&fh, b + lf + 4, sizeof(fh));
    if (fh.NumberOfSections == 0 || fh.NumberOfSections > 96) return false;
    const std::size_t optOff = (std::size_t)lf + 4 + sizeof(IMAGE_FILE_HEADER);
    if (optOff + 2 > n || optOff + fh.SizeOfOptionalHeader > n) return false;
    WORD magic;
    std::memcpy(&magic, b + optOff, 2);
    DWORD nDirs = 0;
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 oh{};
        std::memcpy(&oh, b + optOff, std::min<std::size_t>(fh.SizeOfOptionalHeader, sizeof(oh)));
        pi.is64 = true;
        pi.imageBase = oh.ImageBase; pi.sizeOfImage = oh.SizeOfImage; pi.sizeOfHeaders = oh.SizeOfHeaders;
        pi.entryRva = oh.AddressOfEntryPoint; pi.fileAlign = oh.FileAlignment; pi.sectAlign = oh.SectionAlignment;
        pi.dllChars = oh.DllCharacteristics; pi.subsystem = oh.Subsystem;
        nDirs = std::min<DWORD>(oh.NumberOfRvaAndSizes, 16);
        std::memcpy(pi.dirs, oh.DataDirectory, nDirs * sizeof(IMAGE_DATA_DIRECTORY));
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32 oh{};
        std::memcpy(&oh, b + optOff, std::min<std::size_t>(fh.SizeOfOptionalHeader, sizeof(oh)));
        pi.imageBase = oh.ImageBase; pi.sizeOfImage = oh.SizeOfImage; pi.sizeOfHeaders = oh.SizeOfHeaders;
        pi.entryRva = oh.AddressOfEntryPoint; pi.fileAlign = oh.FileAlignment; pi.sectAlign = oh.SectionAlignment;
        pi.dllChars = oh.DllCharacteristics; pi.subsystem = oh.Subsystem;
        nDirs = std::min<DWORD>(oh.NumberOfRvaAndSizes, 16);
        std::memcpy(pi.dirs, oh.DataDirectory, nDirs * sizeof(IMAGE_DATA_DIRECTORY));
    } else {
        return false;
    }
    if (strict) {
        if (fh.Machine != IMAGE_FILE_MACHINE_AMD64 && fh.Machine != IMAGE_FILE_MACHINE_I386 && fh.Machine != 0xAA64)
            return false;
        if (!pi.fileAlign || (pi.fileAlign & (pi.fileAlign - 1)) || pi.sectAlign < pi.fileAlign) return false;
        if (!pi.sizeOfImage || pi.sizeOfImage > 0x40000000u) return false;
    }
    const std::size_t secOff = optOff + fh.SizeOfOptionalHeader;
    if (secOff + (std::size_t)fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > n) return false;
    pi.secs.resize(fh.NumberOfSections);
    std::memcpy(pi.secs.data(), b + secOff, fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER));
    if (strict) {
        for (auto& s : pi.secs)
            if (s.VirtualAddress > pi.sizeOfImage) return false;
    }
    pi.lfanew = (std::size_t)lf; pi.optOff = optOff; pi.secOff = secOff;
    pi.machine = fh.Machine; pi.nsec = fh.NumberOfSections; pi.timeStamp = fh.TimeDateStamp;
    pi.characteristics = fh.Characteristics;
    pi.ok = true;
    return true;
}

// Same acceptance as ParsePe(strict=false) but allocation-free: safe inside the hooks, where
// ParsePe's std::vector would hit the heap from inside an allocator call.
static bool PeSane(const BYTE* b, std::size_t n) {
    if (n < 0x40 || b[0] != 'M' || b[1] != 'Z') return false;
    LONG lf;
    std::memcpy(&lf, b + 0x3C, 4);
    if (lf < 0x40 || (std::size_t)lf + 4 + sizeof(IMAGE_FILE_HEADER) + 2 > n) return false;
    if (std::memcmp(b + lf, "PE\0\0", 4) != 0) return false;
    IMAGE_FILE_HEADER fh;
    std::memcpy(&fh, b + lf + 4, sizeof(fh));
    if (fh.NumberOfSections == 0 || fh.NumberOfSections > 96) return false;
    const std::size_t optOff = (std::size_t)lf + 4 + sizeof(IMAGE_FILE_HEADER);
    WORD magic;
    std::memcpy(&magic, b + optOff, 2);
    if (magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC && magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) return false;
    return optOff + fh.SizeOfOptionalHeader + (std::size_t)fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) <= n;
}

static bool ReadHeaderPage(uintptr_t base, BYTE* page /*0x1000*/, PeInfo* pi = nullptr) {
    std::size_t got = 0;
    ReadMem(base, page, 0x1000, &got);
    if (got < 0x200) return false;
    PeInfo tmp;
    const bool ok = ParsePe(page, got, pi ? *pi : tmp, false);
    return ok;
}

static std::string SecName(const IMAGE_SECTION_HEADER& s) {
    char n[9] = {};
    std::memcpy(n, s.Name, 8);
    return n;
}

static std::size_t RvaToOff(const PeInfo& pi, DWORD rva) {
    for (auto& s : pi.secs) {
        const DWORD sz = std::max<DWORD>(s.Misc.VirtualSize, s.SizeOfRawData);
        if (rva >= s.VirtualAddress && rva < s.VirtualAddress + sz) {
            const DWORD d = rva - s.VirtualAddress;
            if (d >= s.SizeOfRawData) return SIZE_MAX;
            return (std::size_t)s.PointerToRawData + d;
        }
    }
    if (rva < pi.sizeOfHeaders) return rva;
    return SIZE_MAX;
}

static void ApplyRelocs(BYTE* f, std::size_t n, const PeInfo& pi, int64_t delta) {
    if (!delta) return;
    const auto& d = pi.dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!d.VirtualAddress || !d.Size) return;
    std::size_t off = RvaToOff(pi, d.VirtualAddress);
    if (off == SIZE_MAX) return;
    const std::size_t end = std::min(n, off + d.Size);
    while (off + 8 <= end) {
        IMAGE_BASE_RELOCATION br;
        std::memcpy(&br, f + off, 8);
        if (br.SizeOfBlock < 8 || off + br.SizeOfBlock > end) break;
        const std::size_t cnt = (br.SizeOfBlock - 8) / 2;
        for (std::size_t i = 0; i < cnt; ++i) {
            WORD e;
            std::memcpy(&e, f + off + 8 + i * 2, 2);
            const int type = e >> 12;
            const std::size_t fo = RvaToOff(pi, br.VirtualAddress + (e & 0xFFF));
            if (fo == SIZE_MAX) continue;
            if (type == IMAGE_REL_BASED_DIR64 && fo + 8 <= n) {
                uint64_t v; std::memcpy(&v, f + fo, 8); v += (uint64_t)delta; std::memcpy(f + fo, &v, 8);
            } else if (type == IMAGE_REL_BASED_HIGHLOW && fo + 4 <= n) {
                uint32_t v; std::memcpy(&v, f + fo, 4); v += (uint32_t)delta; std::memcpy(f + fo, &v, 4);
            }
        }
        off += br.SizeOfBlock;
    }
}

// Calls cb(name, rva) for every named, non-forwarded export. `mapped` = image layout (rva == offset).
template <class F>
static void ForEachExport(const BYTE* img, std::size_t n, const PeInfo& pi, bool mapped, F cb) {
    auto off = [&](DWORD rva) -> std::size_t { return mapped ? (rva < n ? rva : SIZE_MAX) : RvaToOff(pi, rva); };
    const auto& d = pi.dirs[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!d.VirtualAddress || !d.Size) return;
    const std::size_t eo = off(d.VirtualAddress);
    if (eo == SIZE_MAX || eo + sizeof(IMAGE_EXPORT_DIRECTORY) > n) return;
    IMAGE_EXPORT_DIRECTORY ed;
    std::memcpy(&ed, img + eo, sizeof(ed));
    const std::size_t no = off(ed.AddressOfNames), oo = off(ed.AddressOfNameOrdinals), fo = off(ed.AddressOfFunctions);
    if (no == SIZE_MAX || oo == SIZE_MAX || fo == SIZE_MAX) return;
    const DWORD cnt = std::min<DWORD>(ed.NumberOfNames, 65536);
    for (DWORD i = 0; i < cnt; ++i) {
        if (no + i * 4 + 4 > n || oo + i * 2 + 2 > n) break;
        DWORD nameRva; WORD ord;
        std::memcpy(&nameRva, img + no + i * 4, 4);
        std::memcpy(&ord, img + oo + i * 2, 2);
        if (ord >= ed.NumberOfFunctions || fo + (std::size_t)ord * 4 + 4 > n) continue;
        DWORD fRva;
        std::memcpy(&fRva, img + fo + (std::size_t)ord * 4, 4);
        if (fRva >= d.VirtualAddress && fRva < d.VirtualAddress + d.Size) continue;  // forwarder
        const std::size_t nm = off(nameRva);
        if (nm == SIZE_MAX) continue;
        const std::size_t maxLen = std::min<std::size_t>(n - nm, 256);
        const char* s = reinterpret_cast<const char*>(img + nm);
        const std::size_t len = strnlen(s, maxLen);
        if (len == 0 || len == maxLen) continue;
        cb(std::string(s, len), fRva);
    }
}

// Rewrites a mapped-layout header so IDA / PE parsers read the dump as-is:
// raw pointers = virtual addresses, ImageBase = where it actually lived.
static void RealignHeader(BYTE* page, std::size_t n, uintptr_t actualBase, std::size_t dumpSize) {
    PeInfo pi;
    if (!ParsePe(page, n, pi, false)) return;
    if (pi.is64) {
        const uint64_t b = actualBase;
        std::memcpy(page + pi.optOff + offsetof(IMAGE_OPTIONAL_HEADER64, ImageBase), &b, 8);
        std::memcpy(page + pi.optOff + offsetof(IMAGE_OPTIONAL_HEADER64, FileAlignment), &pi.sectAlign, 4);
    } else {
        const DWORD b = (DWORD)actualBase;
        std::memcpy(page + pi.optOff + offsetof(IMAGE_OPTIONAL_HEADER32, ImageBase), &b, 4);
        std::memcpy(page + pi.optOff + offsetof(IMAGE_OPTIONAL_HEADER32, FileAlignment), &pi.sectAlign, 4);
    }
    const DWORD align = pi.sectAlign ? pi.sectAlign : 0x1000;
    for (WORD i = 0; i < pi.nsec; ++i) {
        IMAGE_SECTION_HEADER s = pi.secs[i];
        DWORD sz = std::max<DWORD>(s.Misc.VirtualSize, s.SizeOfRawData);
        sz = (sz + align - 1) & ~(align - 1);
        if (s.VirtualAddress >= dumpSize) sz = 0;
        else if ((std::size_t)s.VirtualAddress + sz > dumpSize) sz = (DWORD)(dumpSize - s.VirtualAddress);
        s.PointerToRawData = s.VirtualAddress;
        s.SizeOfRawData = sz;
        std::memcpy(page + pi.secOff + i * sizeof(IMAGE_SECTION_HEADER), &s, sizeof(s));
    }
}

// ============================================================================
// ntdll bits
// ============================================================================
using NtStatus = LONG;
struct UStr { USHORT Length; USHORT MaximumLength; PWSTR Buffer; };
struct LdrNotifData { ULONG Flags; const UStr* FullDllName; const UStr* BaseDllName; PVOID DllBase; ULONG SizeOfImage; };
struct ThreadBasicInfo {
    LONG ExitStatus; PVOID TebBaseAddress; HANDLE UniqueProcess; HANDLE UniqueThread;
    ULONG_PTR AffinityMask; LONG Priority; LONG BasePriority;
};

using PFN_NtAllocateVirtualMemory = NtStatus(NTAPI*)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
using PFN_NtProtectVirtualMemory  = NtStatus(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
using PFN_NtFreeVirtualMemory     = NtStatus(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG);
using PFN_NtMapViewOfSection      = NtStatus(NTAPI*)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, DWORD, ULONG, ULONG);
using PFN_NtUnmapViewOfSection    = NtStatus(NTAPI*)(HANDLE, PVOID);
using PFN_NtCreateThreadEx        = NtStatus(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
using PFN_NtWriteVirtualMemory    = NtStatus(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
using PFN_NtQueryInformationThread = NtStatus(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using PFN_LdrDllNotification      = VOID(CALLBACK*)(ULONG, const LdrNotifData*, PVOID);
using PFN_LdrRegisterDllNotification   = NtStatus(NTAPI*)(ULONG, PFN_LdrDllNotification, PVOID, PVOID*);
using PFN_LdrUnregisterDllNotification = NtStatus(NTAPI*)(PVOID);

static HMODULE g_ntdll = nullptr;
static uintptr_t g_exeBase = 0;
static PFN_NtQueryInformationThread p_NtQueryInformationThread = nullptr;
static PFN_LdrRegisterDllNotification p_LdrRegisterDllNotification = nullptr;
static PFN_LdrUnregisterDllNotification p_LdrUnregisterDllNotification = nullptr;

template <class T> static T NtProc(const char* name) {
    return reinterpret_cast<T>(reinterpret_cast<void*>(GetProcAddress(g_ntdll, name)));
}

static wchar_t g_winDir[MAX_PATH] = {};  // lowercase, trailing backslash
static std::size_t g_winDirLen = 0;

// Thread-local state read straight from TEB->TlsSlots: no allocation, no LastError side effects
// (MinGW's thread_local goes through emutls/malloc, which is poison inside an allocator hook).
static DWORD g_tlsIdx = TLS_OUT_OF_INDEXES;
constexpr uintptr_t kInternalBit = 1u << 16;
static inline uintptr_t& TlsWord() {
    return reinterpret_cast<uintptr_t*>(reinterpret_cast<BYTE*>(NtCurrentTeb()) + 0x1480)[g_tlsIdx];
}
static void SetInternal(bool on) {
    uintptr_t& w = TlsWord();
    w = on ? (w | kInternalBit) : (w & ~kInternalBit);
}

static bool IsSystemPath(const wchar_t* p, std::size_t len) {
    if (len >= 4 && p[0] == L'\\' && (p[1] == L'\\' || p[1] == L'?') && p[2] == L'?' && p[3] == L'\\') { p += 4; len -= 4; }
    return g_winDirLen && len >= g_winDirLen && _wcsnicmp(p, g_winDir, g_winDirLen) == 0;
}

// ============================================================================
// lock-free tables the hooks can read without allocating or locking
// ============================================================================
// sorted module ranges, seqlock. plumbing = Windows modules + this exe (skipped for origin)
struct ModRange { uintptr_t base, end; uint32_t plumbing, pad; };
constexpr std::size_t kMaxMods = 2048;
static ModRange g_mods[kMaxMods];
static std::atomic<uint32_t> g_modCount{0};
static std::atomic<uint32_t> g_modSeq{0};
static SRWLOCK g_modWriteLock = SRWLOCK_INIT;

static void ModInsert(uintptr_t b, uintptr_t e, bool plumbing) {
    AcquireSRWLockExclusive(&g_modWriteLock);
    const uint32_t n = g_modCount.load(std::memory_order_relaxed);
    uint32_t pos = 0;
    while (pos < n && g_mods[pos].base < b) ++pos;
    g_modSeq.fetch_add(1, std::memory_order_acq_rel);
    std::atomic_thread_fence(std::memory_order_release);
    if (pos < n && g_mods[pos].base == b) {
        g_mods[pos].end = e;
        g_mods[pos].plumbing = plumbing;
    } else if (n < kMaxMods) {
        std::memmove(&g_mods[pos + 1], &g_mods[pos], (n - pos) * sizeof(ModRange));
        g_mods[pos] = ModRange{b, e, plumbing ? 1u : 0u, 0};
        g_modCount.store(n + 1, std::memory_order_relaxed);
    }
    std::atomic_thread_fence(std::memory_order_release);
    g_modSeq.fetch_add(1, std::memory_order_release);
    ReleaseSRWLockExclusive(&g_modWriteLock);
}

static void ModRemove(uintptr_t b) {
    AcquireSRWLockExclusive(&g_modWriteLock);
    const uint32_t n = g_modCount.load(std::memory_order_relaxed);
    for (uint32_t i = 0; i < n; ++i) {
        if (g_mods[i].base != b) continue;
        g_modSeq.fetch_add(1, std::memory_order_acq_rel);
        std::atomic_thread_fence(std::memory_order_release);
        std::memmove(&g_mods[i], &g_mods[i + 1], (n - i - 1) * sizeof(ModRange));
        g_modCount.store(n - 1, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_release);
        g_modSeq.fetch_add(1, std::memory_order_release);
        break;
    }
    ReleaseSRWLockExclusive(&g_modWriteLock);
}

// -1 = not in a module, 0 = plumbing module, 1 = any other module
static int ModLookup(uintptr_t v) {
    for (int tries = 0; tries < 64; ++tries) {
        const uint32_t s1 = g_modSeq.load(std::memory_order_acquire);
        if (s1 & 1) { YieldProcessor(); continue; }
        const uint32_t n = std::min<uint32_t>(g_modCount.load(std::memory_order_relaxed), (uint32_t)kMaxMods);
        uint32_t lo = 0, hi = n;
        while (lo < hi) {
            const uint32_t mid = (lo + hi) / 2;
            if (g_mods[mid].base <= v) lo = mid + 1; else hi = mid;
        }
        int res = -1;
        if (lo > 0 && v < g_mods[lo - 1].end) res = g_mods[lo - 1].plumbing ? 0 : 1;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (g_modSeq.load(std::memory_order_relaxed) == s1) return res;
    }
    return -1;
}

// tracked unbacked exec allocations (filled by hooks and by the scanner)
enum : uint32_t { kTrExec = 1, kTrMapped = 2, kTrImage = 4, kTrDumped = 8 };
struct TrackSlot { std::atomic<uintptr_t> base; std::atomic<uintptr_t> size; std::atomic<uint32_t> flags; };
constexpr std::size_t kMaxTrack = 1024;
static TrackSlot g_track[kMaxTrack];
static std::atomic<uint32_t> g_trackUsed{0};

static int TrackFind(uintptr_t v) {
    const uint32_t n = std::min<uint32_t>(g_trackUsed.load(std::memory_order_acquire), (uint32_t)kMaxTrack);
    for (uint32_t i = 0; i < n; ++i) {
        const uintptr_t b = g_track[i].base.load(std::memory_order_acquire);
        if (b && v >= b && v < b + g_track[i].size.load(std::memory_order_relaxed)) return (int)i;
    }
    return -1;
}

static void TrackAdd(uintptr_t base, std::size_t size, uint32_t flags) {
    if (!base || !size) return;
    const uint32_t n = std::min<uint32_t>(g_trackUsed.load(std::memory_order_acquire), (uint32_t)kMaxTrack);
    for (uint32_t i = 0; i < n; ++i) {
        if (g_track[i].base.load(std::memory_order_acquire) == base) {
            uintptr_t cur = g_track[i].size.load(std::memory_order_relaxed);
            if (size > cur) g_track[i].size.store(size, std::memory_order_relaxed);
            g_track[i].flags.fetch_or(flags, std::memory_order_relaxed);
            return;
        }
    }
    for (uint32_t i = 0; i < n; ++i) {
        uintptr_t z = 0;
        if (g_track[i].base.compare_exchange_strong(z, ~uintptr_t(0))) {
            g_track[i].size.store(size, std::memory_order_relaxed);
            g_track[i].flags.store(flags, std::memory_order_relaxed);
            g_track[i].base.store(base, std::memory_order_release);
            return;
        }
    }
    const uint32_t i = g_trackUsed.fetch_add(1, std::memory_order_acq_rel);
    if (i >= kMaxTrack) { g_trackUsed.store((uint32_t)kMaxTrack); return; }
    g_track[i].size.store(size, std::memory_order_relaxed);
    g_track[i].flags.store(flags, std::memory_order_relaxed);
    g_track[i].base.store(base, std::memory_order_release);
}

// header cache: copy of a PE header page taken before anyone gets the chance to wipe it.
//
// slot.base: 0 = empty, kHdrBusy = being filled, B = cached header of the image at B,
//            B|1 = released (region freed / journal-only revision): no longer returned by
//            CachedHeader, kept until the header journal has written it to disk.
// A published slot's data never changes; a newer version of a header goes into a fresh slot.
// Only the header-watch thread returns slots to 0, so data behind a non-zero base is stable.
enum : uint8_t {
    kSrcAlloc, kSrcProtect, kSrcThread, kSrcOrigin, kSrcMapView, kSrcDllNotify, kSrcScan, kSrcEmbedded,
    kSrcUnlisted, kSrcWatch
};
static const char* kSrcNames[] = {"alloc-hook",  "protect-hook", "thread-hook", "origin",         "mapview-hook",
                                  "dll-notify",  "scan",         "embedded",    "unlisted-image", "watcher"};
struct HdrSlot { std::atomic<uintptr_t> base; std::atomic<uint64_t> gen; uint8_t src; BYTE data[0x1000]; };
constexpr std::size_t kMaxHdr = 256;
constexpr uintptr_t kHdrBusy = 2;
static HdrSlot g_hdr[kMaxHdr];
static std::atomic<uint64_t> g_hdrGen{0};
static std::atomic<bool> g_hdrJournal{false};  // header-watch thread running: released slots get journaled

static const BYTE* CachedHeader(uintptr_t base) {
    for (auto& s : g_hdr)
        if (s.base.load(std::memory_order_acquire) == base) return s.data;
    return nullptr;
}

// a base can be freed and reused; a stale cached header would read as "wiped" later
static void UncacheHeader(uintptr_t base) {
    const uintptr_t to = g_hdrJournal.load(std::memory_order_relaxed) ? (base | 1) : 0;
    for (auto& s : g_hdr) {
        uintptr_t b = base;
        s.base.compare_exchange_strong(b, to);
    }
}

// Claims an empty slot and fills it from `page`, or from live memory at `base` if page == nullptr.
// Alloc-free (hook-safe). Returns the slot index or -1.
static int StoreHeader(uintptr_t base, const BYTE* page, uint8_t src, bool journalOnly) {
    for (std::size_t i = 0; i < kMaxHdr; ++i) {
        HdrSlot& s = g_hdr[i];
        uintptr_t z = 0;
        if (!s.base.compare_exchange_strong(z, kHdrBusy)) continue;
        std::size_t got = sizeof(s.data);
        if (page) {
            std::memcpy(s.data, page, sizeof(s.data));
        } else {
            std::memset(s.data, 0, sizeof(s.data));
            ReadMem(base, s.data, sizeof(s.data), &got);  // straight into the slot, no stack copy
        }
        if (got >= 0x200 && PeSane(s.data, got)) {
            s.src = src;
            s.gen.store(g_hdrGen.fetch_add(1, std::memory_order_relaxed) + 1, std::memory_order_relaxed);
            s.base.store(journalOnly ? (base | 1) : base, std::memory_order_release);
            return (int)i;
        }
        std::memset(s.data, 0, sizeof(s.data));
        s.base.store(0, std::memory_order_release);
        return -1;
    }
    return -1;
}

static void CacheHeader(uintptr_t base, uint8_t src) {
    if (!base || CachedHeader(base)) return;
    WORD mz = 0;
    if (!Rd(base, mz) || mz != IMAGE_DOS_SIGNATURE) return;
    StoreHeader(base, nullptr, src, false);
}

// ============================================================================
// event ring (MPSC, overwrite-on-overflow, POD only)
// ============================================================================
enum class Ev : uint8_t {
    Alloc, Protect, ImageRwx, Free, MapView, Unmap, Thread, DllLoad, DllUnload,
    RemoteAlloc, RemoteProtect, RemoteWrite, RemoteThread, RemoteMap
};

struct EventData {
    Ev type;
    uint8_t originKind;  // 0 host/windows, 1 module, 2 unbacked (tracked), 3 unbacked, 4 unlisted image
    uint8_t regionType;  // 0 ?, 1 image, 2 mapped, 3 private
    uint8_t pad;
    DWORD tid, pid;
    ULONG prot, oldProt, flags;
    LONG status;
    uintptr_t base, size, extra, extra2, origin;
    wchar_t path[MAX_PATH];
};

constexpr std::size_t kRing = 4096;
struct Slot { std::atomic<uint64_t> seq; EventData d; };
static Slot g_ring[kRing];
static std::atomic<uint64_t> g_ringHead{0};
static uint64_t g_ringTail = 0;  // consumer (monitor) only
static uint64_t g_ringDropped = 0;

static void Push(const EventData& d) {
    const uint64_t i = g_ringHead.fetch_add(1, std::memory_order_acq_rel);
    Slot& s = g_ring[i % kRing];
    s.seq.store(0, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    std::memcpy(&s.d, &d, sizeof(d));
    s.seq.store(i + 1, std::memory_order_release);
}

static bool PopEvent(EventData& out) {
    for (int guard = 0; guard < 64; ++guard) {
        const uint64_t head = g_ringHead.load(std::memory_order_acquire);
        if (g_ringTail >= head) return false;
        if (head - g_ringTail > kRing) { g_ringDropped += head - g_ringTail - kRing; g_ringTail = head - kRing; }
        Slot& s = g_ring[g_ringTail % kRing];
        const uint64_t s1 = s.seq.load(std::memory_order_acquire);
        if (s1 == g_ringTail + 1) {
            std::memcpy(&out, &s.d, sizeof(out));
            std::atomic_thread_fence(std::memory_order_acquire);
            if (s.seq.load(std::memory_order_relaxed) == s1) { ++g_ringTail; return true; }
            continue;
        }
        if (s1 > g_ringTail + 1) { ++g_ringTail; ++g_ringDropped; continue; }  // lapped
        return false;  // writer still filling it; next drain
    }
    return false;
}

// ============================================================================
// origin attribution: walk raw stack qwords, take the first that looks like a return address
// (preceded by a call) and isn't inside Windows/this exe. No unwinder -> no loader locks.
// ============================================================================
static int FfCallLen(const BYTE* p, std::size_t avail) {
    if (avail < 2) return -1;
    const BYTE modrm = p[1];
    if (((modrm >> 3) & 7) != 2) return -1;  // FF /2 = call near indirect
    const int mod = modrm >> 6, rm = modrm & 7;
    int len = 2;
    if (mod == 3) return len;
    if (rm == 4) {
        if (avail < 3) return -1;
        ++len;
        if (mod == 0 && (p[2] & 7) == 5) len += 4;
    } else if (mod == 0 && rm == 5) {
        len += 4;
    }
    if (mod == 1) len += 1;
    else if (mod == 2) len += 4;
    return len;
}

static bool LooksLikeRetAddr(uintptr_t v) {
    BYTE b[8];
    if (!ReadMem(v - 8, b, 8)) return false;
    if (b[3] == 0xE8) return true;  // call rel32
    for (int L = 2; L <= 7; ++L) {
        const int at = 8 - L;
        if (b[at] == 0xFF && FfCallLen(b + at, (std::size_t)(8 - at)) == L) return true;
    }
    return false;
}

struct OriginRes { uintptr_t addr = 0; uint8_t kind = 0; };

static OriginRes FindOrigin() {
    OriginRes r;
    volatile uintptr_t marker = 0;
    const uintptr_t sp = reinterpret_cast<uintptr_t>(&marker) & ~uintptr_t(7);
    const auto* tib = reinterpret_cast<const NT_TIB*>(NtCurrentTeb());
    const uintptr_t top = std::min<uintptr_t>(reinterpret_cast<uintptr_t>(tib->StackBase), sp + cfg::kOriginScanBytes);
    int probes = 0;
    for (uintptr_t p = sp; p + 8 <= top; p += 8) {
        const uintptr_t v = *reinterpret_cast<const uintptr_t*>(p);
        if (v < 0x10000 || v > 0x7FFFFFFEFFFFull) continue;
        const int m = ModLookup(v);
        if (m == 0) continue;
        if (++probes > 256) break;
        if (!LooksLikeRetAddr(v)) continue;
        if (m == 1) { r.addr = v; r.kind = 1; return r; }
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(reinterpret_cast<LPCVOID>(v), &mbi, sizeof(mbi))) continue;
        if (mbi.State != MEM_COMMIT || !IsExec(mbi.Protect)) continue;
        r.addr = v;
        r.kind = mbi.Type == MEM_IMAGE ? 4 : (TrackFind(v) >= 0 ? 2 : 3);
        return r;
    }
    return r;
}

// ============================================================================
// dumping (alloc-free: usable from inside the free/unmap hooks)
// ============================================================================
alignas(64) static BYTE g_dumpBuf[1u << 20];
static SRWLOCK g_dumpLock = SRWLOCK_INIT;
static char g_dumpDir[MAX_PATH] = ".";

static void MakeDumpPath(char* out, std::size_t cap, const char* tag, uintptr_t base, std::size_t size) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    std::snprintf(out, cap, "%s\\%s_%llX_%llX_%02d%02d%02d_%03d.bin", g_dumpDir, tag, (ull)base, (ull)size,
                  st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
}

// Unreadable pages are zero-filled. If the live header is gone and we cached one, it's restored.
static bool DumpRegionTo(const char* path, uintptr_t base, std::size_t size, const BYTE* cachedHdr, bool realign,
                         bool* restored) {
    if (restored) *restored = false;
    size = std::min(size, cfg::kMaxDumpSize);
    AcquireSRWLockExclusive(&g_dumpLock);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) { ReleaseSRWLockExclusive(&g_dumpLock); return false; }
    bool ok = true;
    for (std::size_t done = 0; done < size && ok;) {
        const std::size_t n = std::min(sizeof(g_dumpBuf), size - done);
        std::memset(g_dumpBuf, 0, n);
        uintptr_t cur = base + done;
        const uintptr_t end = cur + n;
        while (cur < end) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (!VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi))) break;
            const uintptr_t rEnd = std::min<uintptr_t>(reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize, end);
            if (rEnd <= cur) break;
            if (mbi.State == MEM_COMMIT && IsReadable(mbi.Protect))
                ReadMem(cur, g_dumpBuf + (cur - (base + done)), rEnd - cur);
            cur = rEnd;
        }
        if (done == 0) {
            if (cachedHdr && !(g_dumpBuf[0] == 'M' && g_dumpBuf[1] == 'Z')) {
                std::memcpy(g_dumpBuf, cachedHdr, std::min<std::size_t>(0x1000, n));
                if (restored) *restored = true;
            }
            if (realign) RealignHeader(g_dumpBuf, std::min<std::size_t>(0x1000, n), base, size);
        }
        DWORD w = 0;
        ok = WriteFile(f, g_dumpBuf, (DWORD)n, &w, nullptr) && w == n;
        done += n;
    }
    CloseHandle(f);
    ReleaseSRWLockExclusive(&g_dumpLock);
    return ok;
}

// ============================================================================
// syscall-stub hooks
//
// x64 Nt* stub:  4C 8B D1        mov r10, rcx
//                B8 xx xx xx xx  mov eax, SSN
//                F6 04 25 08 03 FE 7F 01  test byte [7FFE0308h], 1
//                75 03           jne +3
//                0F 05 C3        syscall ; ret        (+0x12)
//                CD 2E C3        int 2Eh ; ret        (+0x15)
// We overwrite the first 12 bytes with mov rax,imm64/jmp rax. The trampoline re-creates the
// prologue + the SharedUserData test and jumps back into ntdll's own syscall/int2e
// instruction, so no instruction relocation is needed and the syscall still comes from ntdll.
// ============================================================================
struct InstalledHook { const char* name; uintptr_t stub; };
static std::vector<InstalledHook> g_hooks;  // written before monitor starts; read-only afterwards
static BYTE* g_trampPage = nullptr;
static std::size_t g_trampUsed = 0;

static PFN_NtAllocateVirtualMemory o_NtAllocateVirtualMemory = nullptr;
static PFN_NtProtectVirtualMemory  o_NtProtectVirtualMemory  = nullptr;
static PFN_NtFreeVirtualMemory     o_NtFreeVirtualMemory     = nullptr;
static PFN_NtMapViewOfSection      o_NtMapViewOfSection      = nullptr;
static PFN_NtUnmapViewOfSection    o_NtUnmapViewOfSection    = nullptr;
static PFN_NtCreateThreadEx        o_NtCreateThreadEx        = nullptr;
static PFN_NtWriteVirtualMemory    o_NtWriteVirtualMemory    = nullptr;

struct HookScope {
    bool active;
    HookScope() {
        uintptr_t& w = TlsWord();
        active = (w & 0xFFFF) == 0 && !(w & kInternalBit) && g_hooksLive.load(std::memory_order_relaxed);
        ++w;
    }
    ~HookScope() { --TlsWord(); }
};

static bool IsSelfProcess(HANDLE h) {
    return h == GetCurrentProcess() || (h && GetProcessId(h) == GetCurrentProcessId());
}

static uint8_t RegionKind(uintptr_t a, uintptr_t* allocBase = nullptr) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(reinterpret_cast<LPCVOID>(a), &mbi, sizeof(mbi))) return 0;
    if (allocBase) *allocBase = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
    return mbi.Type == MEM_IMAGE ? 1 : mbi.Type == MEM_MAPPED ? 2 : mbi.Type == MEM_PRIVATE ? 3 : 0;
}

static std::size_t AllocSpan(uintptr_t allocBase) {
    std::size_t span = 0;
    uintptr_t cur = allocBase;
    for (int i = 0; i < 4096; ++i) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi))) break;
        if (reinterpret_cast<uintptr_t>(mbi.AllocationBase) != allocBase || mbi.State == MEM_FREE) break;
        span += mbi.RegionSize;
        cur = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    }
    return span;
}

static void InitEvent(EventData& e, Ev t) {
    std::memset(&e, 0, sizeof(e));
    e.type = t;
    e.tid = GetCurrentThreadId();
}

static void TrackFromAddr(uintptr_t addr, uint32_t flags, uint8_t src) {
    uintptr_t ab = 0;
    if (!RegionKind(addr, &ab) || !ab) return;
    TrackAdd(ab, AllocSpan(ab), flags);
    CacheHeader(ab, src);
}

static void Attribute(EventData& e) {
    const OriginRes o = FindOrigin();
    e.origin = o.addr;
    e.originKind = o.kind;
    // Code calling in from unbacked / unlisted memory is usually the mapped image itself (its DllMain,
    // CRT init, or the mapper's shellcode stub) and the header wipe tends to follow right after:
    // grab the header now.
    if (o.kind >= 2) {
        const int ti = TrackFind(o.addr);
        const uintptr_t tb = ti >= 0 ? g_track[ti].base.load(std::memory_order_acquire) : 0;
        if (tb && tb != ~uintptr_t(0)) CacheHeader(tb, kSrcOrigin);
        else TrackFromAddr(o.addr, kTrExec | (o.kind == 4 ? (uint32_t)kTrImage : 0u), kSrcOrigin);
    }
}

static void SetEventPath(EventData& e, const char* p) {
    MultiByteToWideChar(CP_ACP, 0, p, -1, e.path, MAX_PATH);
    e.path[MAX_PATH - 1] = 0;
}

static NtStatus NTAPI Hk_NtAllocateVirtualMemory(HANDLE proc, PVOID* base, ULONG_PTR zb, PSIZE_T size, ULONG type, ULONG prot) {
    HookScope hs;
    const NtStatus st = o_NtAllocateVirtualMemory(proc, base, zb, size, type, prot);
    if (!hs.active || st < 0 || !base) return st;
    const bool self = IsSelfProcess(proc);
    if (self && !IsExec(prot)) return st;
    EventData e;
    InitEvent(e, self ? Ev::Alloc : Ev::RemoteAlloc);
    e.base = reinterpret_cast<uintptr_t>(*base);
    e.size = size ? *size : 0;
    e.prot = prot;
    e.flags = type;
    if (self) { e.regionType = RegionKind(e.base); TrackFromAddr(e.base, kTrExec, kSrcAlloc); }
    else e.pid = GetProcessId(proc);
    Attribute(e);
    Push(e);
    return st;
}

static NtStatus NTAPI Hk_NtProtectVirtualMemory(HANDLE proc, PVOID* base, PSIZE_T size, ULONG np, PULONG old) {
    HookScope hs;
    const NtStatus st = o_NtProtectVirtualMemory(proc, base, size, np, old);
    if (!hs.active || st < 0 || !base || !size) return st;
    const ULONG op = old ? *old : 0;
    const bool self = IsSelfProcess(proc);
    EventData e;
    if (self) {
        const uintptr_t b = reinterpret_cast<uintptr_t>(*base);
        uintptr_t ab = 0;
        const uint8_t rk = RegionKind(b, &ab);
        // Any protection change on tracked non-image memory, including non-exec ones: mappers set
        // per-section protections once the image is laid out, and the header page is often made
        // writable right before it gets zeroed. Either way the header is still there now.
        if (rk != 1 && ab && TrackFind(b) >= 0) CacheHeader(ab, kSrcProtect);
        // image memory: the loader flips .text RW->RX during relocation all the time; only RWX is odd
        if (rk == 1 ? !IsRwx(np) : !(IsExec(np) || IsExec(op))) return st;
        InitEvent(e, rk == 1 ? Ev::ImageRwx : Ev::Protect);
        e.base = b;
        e.size = *size;
        e.prot = np;
        e.oldProt = op;
        e.regionType = rk;
        if (rk != 1 && IsExec(np)) TrackFromAddr(b, kTrExec | (rk == 2 ? (uint32_t)kTrMapped : 0u), kSrcProtect);
    } else {
        if (!IsExec(np)) return st;
        InitEvent(e, Ev::RemoteProtect);
        e.base = reinterpret_cast<uintptr_t>(*base);
        e.size = *size;
        e.prot = np;
        e.oldProt = op;
        e.pid = GetProcessId(proc);
    }
    Attribute(e);
    Push(e);
    return st;
}

static void DumpTrackedBeforeRelease(Ev type, uintptr_t addr, std::size_t reqSize, ULONG freeType) {
    const int ti = TrackFind(addr);
    if (ti < 0) return;
    TrackSlot& s = g_track[ti];
    const uintptr_t tb = s.base.load(std::memory_order_acquire);
    const std::size_t ts = s.size.load(std::memory_order_relaxed);
    const uint32_t fl = s.flags.load(std::memory_order_relaxed);
    EventData e;
    InitEvent(e, type);
    e.base = addr;
    e.size = reqSize;
    e.flags = freeType;
    e.extra = tb;
    e.extra2 = ts;
    Attribute(e);
    if (g_dumpOnFree.load() && !(fl & kTrDumped)) {
        char path[MAX_PATH];
        MakeDumpPath(path, sizeof(path), type == Ev::Free ? "onfree" : "onunmap", tb, ts);
        bool restored = false;
        if (DumpRegionTo(path, tb, ts, CachedHeader(tb), (fl & kTrImage) != 0, &restored)) {
            SetEventPath(e, path);
            e.status = restored ? 1 : 0;
        }
        s.flags.fetch_or(kTrDumped);
    }
    const bool release = type == Ev::Unmap || (freeType & MEM_RELEASE);
    if (release) { s.base.store(0, std::memory_order_release); UncacheHeader(tb); }
    Push(e);
}

static NtStatus NTAPI Hk_NtFreeVirtualMemory(HANDLE proc, PVOID* base, PSIZE_T size, ULONG type) {
    HookScope hs;
    if (hs.active && base && *base && IsSelfProcess(proc))
        DumpTrackedBeforeRelease(Ev::Free, reinterpret_cast<uintptr_t>(*base), size ? *size : 0, type);
    return o_NtFreeVirtualMemory(proc, base, size, type);
}

static NtStatus NTAPI Hk_NtUnmapViewOfSection(HANDLE proc, PVOID base) {
    HookScope hs;
    if (hs.active && base && IsSelfProcess(proc))
        DumpTrackedBeforeRelease(Ev::Unmap, reinterpret_cast<uintptr_t>(base), 0, 0);
    return o_NtUnmapViewOfSection(proc, base);
}

static NtStatus NTAPI Hk_NtMapViewOfSection(HANDLE sec, HANDLE proc, PVOID* base, ULONG_PTR zb, SIZE_T commit,
                                            PLARGE_INTEGER off, PSIZE_T view, DWORD inherit, ULONG at, ULONG prot) {
    HookScope hs;
    const NtStatus st = o_NtMapViewOfSection(sec, proc, base, zb, commit, off, view, inherit, at, prot);
    if (!hs.active || st < 0 || !base || !*base) return st;
    const bool self = IsSelfProcess(proc);
    const uintptr_t b = reinterpret_cast<uintptr_t>(*base);
    EventData e;
    if (self) {
        // SEC_IMAGE views are the loader's bread and butter; those are covered by DLL
        // notifications + the VAD-vs-PEB cross-check. Exec data views are not normal.
        if (RegionKind(b) != 2 || !IsExec(prot)) return st;
        InitEvent(e, Ev::MapView);
        TrackAdd(b, view ? *view : AllocSpan(b), kTrExec | kTrMapped);
        CacheHeader(b, kSrcMapView);
    } else {
        InitEvent(e, Ev::RemoteMap);
        e.pid = GetProcessId(proc);
    }
    e.base = b;
    e.size = view ? *view : 0;
    e.prot = prot;
    e.regionType = 2;
    Attribute(e);
    Push(e);
    return st;
}

static NtStatus NTAPI Hk_NtCreateThreadEx(PHANDLE th, ACCESS_MASK acc, PVOID oa, HANDLE proc, PVOID start, PVOID arg,
                                          ULONG flags, SIZE_T zb, SIZE_T ss, SIZE_T mss, PVOID al) {
    HookScope hs;
    // Before the syscall: once the thread exists it can run the image's entry and wipe the header
    // before we get control back. A start outside any known module is the mapper's stub or the image.
    uint8_t rk = 0;
    if (hs.active && IsSelfProcess(proc) && start) {
        const uintptr_t sa = reinterpret_cast<uintptr_t>(start);
        rk = RegionKind(sa);
        if (rk != 1 || ModLookup(sa) < 0) TrackFromAddr(sa, kTrExec | (rk == 1 ? (uint32_t)kTrImage : 0u), kSrcThread);
    }
    const NtStatus st = o_NtCreateThreadEx(th, acc, oa, proc, start, arg, flags, zb, ss, mss, al);
    if (!hs.active || st < 0) return st;
    const bool self = IsSelfProcess(proc);
    EventData e;
    InitEvent(e, self ? Ev::Thread : Ev::RemoteThread);
    e.base = reinterpret_cast<uintptr_t>(start);
    e.extra = reinterpret_cast<uintptr_t>(arg);
    e.flags = flags;
    if (th && *th) e.extra2 = GetThreadId(*th);
    if (self) e.regionType = rk;
    else e.pid = GetProcessId(proc);
    Attribute(e);
    Push(e);
    return st;
}

static NtStatus NTAPI Hk_NtWriteVirtualMemory(HANDLE proc, PVOID base, PVOID buf, SIZE_T n, PSIZE_T written) {
    HookScope hs;
    const NtStatus st = o_NtWriteVirtualMemory(proc, base, buf, n, written);
    if (hs.active && st >= 0 && !IsSelfProcess(proc)) {
        EventData e;
        InitEvent(e, Ev::RemoteWrite);
        e.base = reinterpret_cast<uintptr_t>(base);
        e.size = n;
        e.pid = GetProcessId(proc);
        Attribute(e);
        Push(e);
    }
    return st;
}

static bool StubLooksClean(const BYTE* s) {
    static const BYTE p0[] = {0x4C, 0x8B, 0xD1, 0xB8};
    static const BYTE p1[] = {0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01, 0x75, 0x03, 0x0F, 0x05, 0xC3, 0xCD, 0x2E, 0xC3};
    return std::memcmp(s, p0, sizeof(p0)) == 0 && std::memcmp(s + 8, p1, sizeof(p1)) == 0;
}

struct HookSpec { const char* name; void* detour; void** original; };

static void InstallHooks() {
    HookSpec specs[] = {
        {"NtProtectVirtualMemory",  reinterpret_cast<void*>(&Hk_NtProtectVirtualMemory),  reinterpret_cast<void**>(&o_NtProtectVirtualMemory)},
        {"NtAllocateVirtualMemory", reinterpret_cast<void*>(&Hk_NtAllocateVirtualMemory), reinterpret_cast<void**>(&o_NtAllocateVirtualMemory)},
        {"NtFreeVirtualMemory",     reinterpret_cast<void*>(&Hk_NtFreeVirtualMemory),     reinterpret_cast<void**>(&o_NtFreeVirtualMemory)},
        {"NtMapViewOfSection",      reinterpret_cast<void*>(&Hk_NtMapViewOfSection),      reinterpret_cast<void**>(&o_NtMapViewOfSection)},
        {"NtUnmapViewOfSection",    reinterpret_cast<void*>(&Hk_NtUnmapViewOfSection),    reinterpret_cast<void**>(&o_NtUnmapViewOfSection)},
        {"NtCreateThreadEx",        reinterpret_cast<void*>(&Hk_NtCreateThreadEx),        reinterpret_cast<void**>(&o_NtCreateThreadEx)},
        {"NtWriteVirtualMemory",    reinterpret_cast<void*>(&Hk_NtWriteVirtualMemory),    reinterpret_cast<void**>(&o_NtWriteVirtualMemory)},
    };

    g_trampPage = static_cast<BYTE*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!g_trampPage) { Log("[!] hooks: trampoline alloc failed"); return; }
    AddOwn(reinterpret_cast<uintptr_t>(g_trampPage));

    struct Pending { BYTE* stub; void* detour; const char* name; };
    std::vector<Pending> todo;
    for (auto& h : specs) {
        auto* stub = NtProc<BYTE*>(h.name);
        if (!stub) { Log(Fmt("[!] hooks: %s not exported", h.name)); continue; }
        if (!StubLooksClean(stub)) {
            Log(Fmt("[!] hooks: %s stub isn't the stock layout (already hooked by AV/EDR?) - skipped", h.name));
            continue;
        }
        DWORD ssn;
        std::memcpy(&ssn, stub + 4, 4);
        BYTE* t = g_trampPage + g_trampUsed;
        g_trampUsed += 64;
        const uintptr_t sysc = reinterpret_cast<uintptr_t>(stub + 0x12);
        const uintptr_t int2e = reinterpret_cast<uintptr_t>(stub + 0x15);
        BYTE code[44] = {
            0x4C, 0x8B, 0xD1,                               // mov r10, rcx
            0xB8, 0, 0, 0, 0,                               // mov eax, ssn
            0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01, // test byte [7FFE0308h], 1
            0x75, 0x0D,                                     // jne +13
            0x49, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0,             // mov r11, stub+0x12
            0x41, 0xFF, 0xE3,                               // jmp r11
            0x49, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0,             // mov r11, stub+0x15
            0x41, 0xFF, 0xE3,                               // jmp r11
        };
        std::memcpy(code + 4, &ssn, 4);
        std::memcpy(code + 20, &sysc, 8);
        std::memcpy(code + 33, &int2e, 8);
        std::memcpy(t, code, sizeof(code));
        *h.original = t;
        todo.push_back({stub, h.detour, h.name});
    }
    DWORD old = 0;
    VirtualProtect(g_trampPage, 0x1000, PAGE_EXECUTE_READ, &old);
    FlushInstructionCache(GetCurrentProcess(), g_trampPage, 0x1000);

    for (auto& p : todo) {
        BYTE patch[12] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};  // mov rax, imm64 ; jmp rax
        const uintptr_t d = reinterpret_cast<uintptr_t>(p.detour);
        std::memcpy(patch + 2, &d, 8);
        if (!VirtualProtect(p.stub, sizeof(patch), PAGE_EXECUTE_READWRITE, &old)) continue;
        std::memcpy(p.stub, patch, sizeof(patch));
        VirtualProtect(p.stub, sizeof(patch), old, &old);
        FlushInstructionCache(GetCurrentProcess(), p.stub, sizeof(patch));
        g_hooks.push_back({p.name, reinterpret_cast<uintptr_t>(p.stub)});
    }
    g_hooksLive = true;
    Log(Fmt("[i] hooks: %zu/%zu ntdll stubs hooked (indirect-syscall trampolines)", g_hooks.size(), std::size(specs)));
}

// ============================================================================
// DLL load notifications (runs under the loader lock: no heavy work, just record it)
// ============================================================================
static PVOID g_notifCookie = nullptr;

static VOID CALLBACK DllNotify(ULONG reason, const LdrNotifData* d, PVOID) {
    if (!d) return;
    EventData e;
    InitEvent(e, reason == 1 ? Ev::DllLoad : Ev::DllUnload);
    e.base = reinterpret_cast<uintptr_t>(d->DllBase);
    e.size = d->SizeOfImage;
    std::size_t len = 0;
    if (d->FullDllName && d->FullDllName->Buffer) {
        len = std::min<std::size_t>(d->FullDllName->Length / sizeof(wchar_t), MAX_PATH - 1);
        std::memcpy(e.path, d->FullDllName->Buffer, len * sizeof(wchar_t));
        e.path[len] = 0;
    }
    if (reason == 1) {
        const bool sys = IsSystemPath(e.path, len);
        ModInsert(e.base, e.base + e.size, sys);
        if (!sys) CacheHeader(e.base, kSrcDllNotify);
        if (!(TlsWord() & kInternalBit)) Attribute(e);
    } else {
        ModRemove(e.base);
        UncacheHeader(e.base);
    }
    Push(e);
}

// ============================================================================
// PEB loader lists
// ============================================================================
struct ModuleInfo {
    uintptr_t base = 0, entry = 0;
    ULONG ldrSize = 0;
    std::wstring path, name;
    uint8_t lists = 0;  // bit0 load order, bit1 memory order, bit2 init order
};

static std::wstring ReadUStr(uintptr_t addr) {
    USHORT len = 0;
    uintptr_t buf = 0;
    if (!Rd(addr, len) || !Rd(addr + 8, buf) || !buf || !len || len > 0x2000) return L"";
    std::wstring s(len / 2, L'\0');
    if (!ReadMem(buf, &s[0], len)) return L"";
    return s;
}

// Walks all three PEB loader lists via ReadProcessMemory (safe vs. concurrent unlinking).
static std::map<uintptr_t, ModuleInfo> WalkLdr() {
    std::map<uintptr_t, ModuleInfo> out;
    const uintptr_t peb = *reinterpret_cast<uintptr_t*>(reinterpret_cast<BYTE*>(NtCurrentTeb()) + 0x60);
    uintptr_t ldr = 0;
    if (!Rd(peb + 0x18, ldr) || !ldr) return out;
    const uintptr_t heads[3] = {ldr + 0x10, ldr + 0x20, ldr + 0x30};
    const uintptr_t linkOff[3] = {0x00, 0x10, 0x20};
    for (int l = 0; l < 3; ++l) {
        uintptr_t cur = 0;
        if (!Rd(heads[l], cur)) continue;
        for (int guard = 0; cur && cur != heads[l] && guard < 4096; ++guard) {
            const uintptr_t entry = cur - linkOff[l];
            uintptr_t dllBase = 0;
            if (Rd(entry + 0x30, dllBase) && dllBase) {
                ModuleInfo& m = out[dllBase];
                if (!m.lists) {
                    m.base = dllBase;
                    Rd(entry + 0x38, m.entry);
                    Rd(entry + 0x40, m.ldrSize);
                    m.path = ReadUStr(entry + 0x48);
                    m.name = ReadUStr(entry + 0x58);
                }
                m.lists |= (uint8_t)(1u << l);
            }
            if (!Rd(cur, cur)) break;
        }
    }
    return out;
}

// Last loader snapshot, monitor thread only. Name lookups go through this instead of
// GetModuleFileName, which takes the loader lock: a target DllMain that never returns would
// otherwise freeze the monitor.
static std::map<uintptr_t, ModuleInfo> g_lastMods;

static const ModuleInfo* ModuleAt(uintptr_t a) {
    auto it = g_lastMods.upper_bound(a);
    if (it == g_lastMods.begin()) return nullptr;
    --it;
    return a < it->first + it->second.ldrSize ? &it->second : nullptr;
}

// ============================================================================
// classification / naming (monitor side, allocations fine here)
// ============================================================================
enum ModClass { MC_System, MC_Game, MC_Target, MC_Host, MC_Other };
static std::set<std::wstring> g_targetsFull, g_targetsName;  // lowercase
static std::wstring g_gameRootLower, g_steamRootLower, g_hostPathLower;
static std::vector<std::pair<std::wstring, std::wstring>> g_devMap;  // \device\harddiskvolume3 -> c:
static std::set<uintptr_t> g_loadLibAddrs;

static ModClass Classify(const std::wstring& pathIn) {
    const std::wstring p = LowerW(StripNtPrefix(pathIn));
    if (p == g_hostPathLower) return MC_Host;
    if (g_targetsFull.count(p) || g_targetsName.count(FileNameW(p))) return MC_Target;
    if (IsSystemPath(p.c_str(), p.size())) return MC_System;
    if (!g_gameRootLower.empty() && p.rfind(g_gameRootLower, 0) == 0) return MC_Game;
    if (!g_steamRootLower.empty() && p.rfind(g_steamRootLower, 0) == 0) return MC_Game;
    return MC_Other;
}

static const char* ClassStr(ModClass c) {
    switch (c) {
        case MC_System: return "sys";
        case MC_Game:   return "game";
        case MC_Target: return "target";
        case MC_Host:   return "host";
        default:        return "OTHER";
    }
}

static void BuildDevMap() {
    wchar_t drives[512] = {};
    if (!GetLogicalDriveStringsW(511, drives)) return;
    for (wchar_t* d = drives; *d; d += std::wcslen(d) + 1) {
        wchar_t letter[3] = {d[0], L':', 0};
        wchar_t dev[MAX_PATH] = {};
        if (QueryDosDeviceW(letter, dev, MAX_PATH)) g_devMap.emplace_back(LowerW(dev), LowerW(letter));
    }
}

static std::wstring MappedFileDos(uintptr_t addr) {
    wchar_t buf[MAX_PATH * 2] = {};
    if (!GetMappedFileNameW(GetCurrentProcess(), reinterpret_cast<LPVOID>(addr), buf, MAX_PATH * 2)) return L"";
    std::wstring p = LowerW(buf);
    for (auto& [dev, letter] : g_devMap)
        if (p.rfind(dev + L"\\", 0) == 0) return letter + p.substr(dev.size());
    return p;
}

static std::wstring ModulePathOf(uintptr_t a, uintptr_t* base = nullptr) {
    const ModuleInfo* m = ModuleAt(a);
    if (!m) return L"";
    if (base) *base = m->base;
    return m->path.empty() ? m->name : m->path;
}

static std::string DescribeAddr(uintptr_t a) {
    if (!a) return "-";
    uintptr_t mb = 0;
    const std::wstring mp = ModulePathOf(a, &mb);
    if (!mp.empty()) return Narrow(FileNameW(mp)) + Fmt("+0x%llX", (ull)(a - mb));
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(reinterpret_cast<LPCVOID>(a), &mbi, sizeof(mbi)) || mbi.State == MEM_FREE) return Hex(a) + " (free)";
    const uintptr_t ab = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
    const char* kind = mbi.Type == MEM_IMAGE ? "UNLISTED-IMAGE" : mbi.Type == MEM_MAPPED ? "UNBACKED-mapped" : "UNBACKED-private";
    return Fmt("%s %s+0x%llX (%s)", kind, Hex(ab).c_str(), (ull)(a - ab), ProtStr(mbi.Protect));
}

static std::string OriginStr(const EventData& e) {
    switch (e.originKind) {
        case 0:  return "host/windows";
        case 1:  return DescribeAddr(e.origin);
        default: return "!! " + DescribeAddr(e.origin);
    }
}

static std::string ProcName(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return "?";
    wchar_t p[MAX_PATH] = {};
    DWORD n = MAX_PATH;
    std::string r = QueryFullProcessImageNameW(h, 0, p, &n) ? Narrow(FileNameW(p)) : "?";
    CloseHandle(h);
    return r;
}

// ============================================================================
// pending dumps
// ============================================================================
struct PendingDump { std::string tag; uintptr_t base; std::size_t size; bool imageLayout; };
static std::mutex g_pendMx;
static std::vector<PendingDump> g_pending;
static std::set<uintptr_t> g_dumped;

static void WriteDumpNow(const PendingDump& p) {
    char path[MAX_PATH];
    MakeDumpPath(path, sizeof(path), p.tag.c_str(), p.base, p.size);
    bool restored = false;
    if (DumpRegionTo(path, p.base, p.size, CachedHeader(p.base), p.imageLayout, &restored))
        Log(Fmt("[DUMP] %s (%llu bytes @ %s)%s%s", path, (ull)p.size, Hex(p.base).c_str(),
                restored ? " [header restored from cache]" : "", p.imageLayout ? " [realigned]" : ""));
    else
        Log(Fmt("[!] dump failed: %s (err %lu)", path, GetLastError()));
}

static void QueueDump(const std::string& tag, uintptr_t base, std::size_t size, bool imageLayout, bool force = false) {
    if (!size) size = 0x1000;
    {
        std::lock_guard<std::mutex> lk(g_pendMx);
        if (force) g_dumped.erase(base);
        if (g_dumped.count(base)) return;
        for (auto& p : g_pending)
            if (p.base == base) { p.size = std::max(p.size, size); return; }
        if (g_autoDump) g_dumped.insert(base);
        else g_pending.push_back({tag, base, size, imageLayout});
    }
    if (g_autoDump) WriteDumpNow({tag, base, size, imageLayout});
    else Log(Fmt("      -> queued %s %s size=0x%llX, press 'd' to dump", tag.c_str(), Hex(base).c_str(), (ull)size));
}

// ============================================================================
// header journal
//
// Every PE header captured from non-module memory is written to dumps\headers\ the moment it's
// seen: the raw 0x1000 page (hdr_<base>_<SizeOfImage>_r<rev>_<time>.bin) plus a row in index.csv
// with the actual base, header ImageBase, SizeOfImage, entry, sections and data directories.
// If the header is wiped later, or the process dies, a dump of the region can still be rebuilt:
// paste the saved page over offset 0 and set ImageBase to the actual base (relocs are already
// applied in memory). Unbacked exec allocations reported without any header get an "inferred"
// row (actual base + VAD span) so there's at least an ImageBase / SizeOfImage to start from.
//
// Runs on the header-watch thread (and the monitor for inferred rows), never inside a hook.
// ============================================================================
#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002
#endif

static std::mutex g_journalMx;
static char g_hdrDir[MAX_PATH] = ".";

static const char kJournalCols[] =
    "time,source,note,rev,base,region,alloc_base,vad_span,image_base,size_of_image,rebase_delta,size_of_headers,"
    "entry_rva,entry_va,machine,characteristics,dll_characteristics,subsystem,timestamp,file_align,section_align,"
    "export,import,reloc,exception,tls,iat,sections,header_file\n";

static std::string NowStr() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    return Fmt("%02d:%02d:%02d.%03d", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
}

static void JournalRow(const std::string& row) {
    std::lock_guard<std::mutex> lk(g_journalMx);
    char path[MAX_PATH];
    std::snprintf(path, sizeof(path), "%s\\index.csv", g_hdrDir);
    const bool fresh = GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES;
    FILE* f = std::fopen(path, "ab");
    if (!f) return;
    if (fresh) std::fputs(kJournalCols, f);
    std::fputs(row.c_str(), f);
    std::fputc('\n', f);
    std::fclose(f);
}

struct RegionDesc { const char* kind = "freed"; uintptr_t allocBase = 0; std::size_t span = 0; };
static RegionDesc DescribeRegion(uintptr_t a) {
    RegionDesc r;
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(reinterpret_cast<LPCVOID>(a), &mbi, sizeof(mbi)) || mbi.State == MEM_FREE) return r;
    r.kind = mbi.Type == MEM_IMAGE ? "image" : mbi.Type == MEM_MAPPED ? "mapped" : "private";
    r.allocBase = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
    r.span = AllocSpan(r.allocBase);
    return r;
}

// `page` must be our own memory (a header slot): the bytes go straight to WriteFile, never through
// a heap buffer, or the raw-PE scanner would find our copy and report it.
static void JournalHeader(uintptr_t base, const BYTE* page, uint8_t src, uint32_t rev, const char* note) {
    PeInfo pi;
    if (!ParsePe(page, 0x1000, pi, false)) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    char file[MAX_PATH];
    std::snprintf(file, sizeof(file), "%s\\hdr_%llX_%lX_r%u_%02d%02d%02d_%03d.bin", g_hdrDir, (ull)base, pi.sizeOfImage,
                  rev, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    bool saved = false;
    HANDLE f = CreateFileA(file, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        saved = WriteFile(f, page, 0x1000, &w, nullptr) && w == 0x1000;
        CloseHandle(f);
    }

    const RegionDesc rd = DescribeRegion(base);
    auto dir = [&](int i) { return Fmt("%lX:%lX", pi.dirs[i].VirtualAddress, pi.dirs[i].Size); };
    std::string secs;
    for (auto& s : pi.secs) {
        std::string nm = SecName(s);
        for (auto& c : nm) if (c == '"' || c == ',' || c == ';' || (unsigned char)c < 0x20) c = '_';
        secs += Fmt("%s%s@%lX+%lX/raw:%lX+%lX/%08lX", secs.empty() ? "" : ";", nm.c_str(), s.VirtualAddress,
                    s.Misc.VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics);
    }
    const char* srcName = src < std::size(kSrcNames) ? kSrcNames[src] : "?";
    JournalRow(Fmt("%s,%s,%s,%u,%s,%s,%s,0x%llX,%s,0x%lX,%lld,0x%lX,0x%lX,%s,0x%X,0x%X,0x%X,%u,0x%08lX,0x%lX,0x%lX,"
                   "%s,%s,%s,%s,%s,%s,\"%s\",%s",
                   NowStr().c_str(), srcName, note, rev, Hex(base).c_str(), rd.kind, Hex(rd.allocBase).c_str(), (ull)rd.span,
                   Hex((uintptr_t)pi.imageBase).c_str(), pi.sizeOfImage, (long long)(base - (uintptr_t)pi.imageBase),
                   pi.sizeOfHeaders, pi.entryRva, pi.entryRva ? Hex(base + pi.entryRva).c_str() : "-", pi.machine,
                   pi.characteristics, pi.dllChars, pi.subsystem, pi.timeStamp, pi.fileAlign, pi.sectAlign,
                   dir(IMAGE_DIRECTORY_ENTRY_EXPORT).c_str(), dir(IMAGE_DIRECTORY_ENTRY_IMPORT).c_str(),
                   dir(IMAGE_DIRECTORY_ENTRY_BASERELOC).c_str(), dir(IMAGE_DIRECTORY_ENTRY_EXCEPTION).c_str(),
                   dir(IMAGE_DIRECTORY_ENTRY_TLS).c_str(), dir(IMAGE_DIRECTORY_ENTRY_IAT).c_str(), secs.c_str(),
                   saved ? file : "<write failed>"));
    Log(Fmt("[HDR] %s PE header @ %s rev %u via %s: ImageBase=%s SizeOfImage=0x%lX entry=+0x%lX sections=%u %s -> %s",
            pi.is64 ? "x64" : "x86", Hex(base).c_str(), rev, srcName, Hex((uintptr_t)pi.imageBase).c_str(),
            pi.sizeOfImage, pi.entryRva, pi.nsec, rd.kind, saved ? file : "<header file write failed>"));
}

// No header was ever seen: the actual base and the VAD span are the best ImageBase / SizeOfImage there is.
static void JournalInferred(uintptr_t base, std::size_t span, int score) {
    const RegionDesc rd = DescribeRegion(base);
    const std::string empty(17, ',');  // size_of_headers .. header_file, all empty
    JournalRow(Fmt("%s,inferred,no header ever seen (score %d),0,%s,%s,%s,0x%llX,%s,0x%llX,0,", NowStr().c_str(), score,
                   Hex(base).c_str(), rd.kind, Hex(rd.allocBase).c_str(), (ull)span, Hex(base).c_str(), (ull)span) +
               empty);
    Log(Fmt("[HDR] no PE header ever seen for %s: journaled inferred ImageBase=%s SizeOfImage=0x%llX (VAD span)",
            Hex(base).c_str(), Hex(base).c_str(), (ull)span));
}

// ---- header-watch thread ----------------------------------------------------
static uint64_t g_hdrJournaled[kMaxHdr];               // gen last journaled per slot (watch thread only)
static std::unordered_map<uintptr_t, uint32_t> g_hdrRevs;  // journaled revisions per base (watch thread only)

static void JournalPass() {
    std::vector<std::pair<uint64_t, std::size_t>> pend;
    for (std::size_t i = 0; i < kMaxHdr; ++i) {
        uintptr_t v = g_hdr[i].base.load(std::memory_order_acquire);
        if (!v || v == kHdrBusy) continue;
        const uint64_t g = g_hdr[i].gen.load(std::memory_order_relaxed);
        if (g != g_hdrJournaled[i]) { pend.emplace_back(g, i); continue; }
        if (!(v & 1)) continue;
        // released and already on disk: free the slot, and forget the base once nothing references it
        if (!g_hdr[i].base.compare_exchange_strong(v, 0)) continue;
        const uintptr_t b = v & ~uintptr_t(1);
        bool any = false;
        for (auto& s : g_hdr) { const uintptr_t o = s.base.load(std::memory_order_relaxed); any |= o && (o & ~uintptr_t(1)) == b; }
        if (!any) g_hdrRevs.erase(b);
    }
    std::sort(pend.begin(), pend.end());  // oldest capture first, so revisions are numbered in order
    for (auto& [g, i] : pend) {
        HdrSlot& s = g_hdr[i];
        const uintptr_t v = s.base.load(std::memory_order_acquire);
        if (!v || v == kHdrBusy || s.gen.load(std::memory_order_relaxed) != g) continue;
        g_hdrJournaled[i] = g;
        if (s.src == kSrcDllNotify) continue;  // a normal LoadLibrary: the file on disk has this header
        const uintptr_t b = v & ~uintptr_t(1);
        const uint32_t rev = ++g_hdrRevs[b];
        JournalHeader(b, s.data, s.src, rev, rev == 1 ? "first capture" : "header changed");
    }
}

struct HdrWatch { bool live = false, capLogged = false; uint32_t stored = 0; uint64_t lastHash = 0; };

// Polls the first page of every tracked exec allocation. Catches headers written and wiped between
// two hooked calls / scan ticks, and records every distinct version of a header (partial writes,
// mappers that patch fields) up to kMaxHdrRevs.
static void PollTracked(BYTE* page, std::unordered_map<uintptr_t, HdrWatch>& watch) {
    const uint32_t n = std::min<uint32_t>(g_trackUsed.load(std::memory_order_acquire), (uint32_t)kMaxTrack);
    for (uint32_t i = 0; i < n; ++i) {
        const uintptr_t b = g_track[i].base.load(std::memory_order_acquire);
        if (!b || b == ~uintptr_t(0)) continue;
        std::memset(page, 0, 0x1000);
        std::size_t got = 0;
        ReadMem(b, page, 0x1000, &got);
        HdrWatch& w = watch[b];
        if (got < 0x200 || !PeSane(page, got)) {
            // got == 0: region freed without a hook seeing it (direct syscall / --nohooks), not a wipe
            if (w.live && got && CachedHeader(b))
                Log(Fmt("[HDR] PE header at %s wiped/overwritten - %u version(s) captured, see dumps\\headers",
                        Hex(b).c_str(), std::max<uint32_t>(w.stored, 1)));
            w.live = false;
            continue;
        }
        w.live = true;
        const uint64_t h = Hash64(page, 0x1000, 0);
        if (h == w.lastHash) continue;
        const BYTE* c = CachedHeader(b);
        if (!c) {
            if (StoreHeader(b, page, kSrcWatch, false) >= 0) { w.lastHash = h; ++w.stored; }
            continue;
        }
        if (Hash64(c, 0x1000, 0) == h) { w.lastHash = h; continue; }  // a hook already cached exactly this
        if (w.stored >= (uint32_t)cfg::kMaxHdrRevs) {
            if (!w.capLogged) Log(Fmt("[HDR] header at %s keeps changing, stopped journaling after %d revisions",
                                      Hex(b).c_str(), cfg::kMaxHdrRevs));
            w.capLogged = true;
            w.lastHash = h;
            continue;
        }
        // The cached copy stays the one used to restore dumps unless it's broken and this one isn't
        // (we caught a header mid-write). Later edits are journaled but don't replace it: a mapper
        // zeroing SizeOfImage or the section table shouldn't poison the restore copy.
        PeInfo oldPi, newPi;
        const bool better = !ParsePe(c, 0x1000, oldPi, true) && ParsePe(page, 0x1000, newPi, true);
        const int idx = StoreHeader(b, page, kSrcWatch, !better);
        if (idx < 0) continue;
        if (better)
            for (std::size_t k = 0; k < kMaxHdr; ++k) {
                if ((int)k == idx) continue;
                uintptr_t o = b;
                g_hdr[k].base.compare_exchange_strong(o, b | 1);
            }
        w.lastHash = h;
        ++w.stored;
    }
}

// Retires cached headers whose region is gone without us seeing the free (direct syscalls, --nohooks),
// and drops watch state for regions that are no longer tracked.
static void SweepHeaders(std::unordered_map<uintptr_t, HdrWatch>& watch) {
    for (auto& s : g_hdr) {
        uintptr_t v = s.base.load(std::memory_order_acquire);
        if (!v || v == kHdrBusy || (v & 1) || s.src == kSrcDllNotify) continue;
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(v), &mbi, sizeof(mbi)) && mbi.State != MEM_FREE) continue;
        s.base.compare_exchange_strong(v, v | 1);
    }
    std::set<uintptr_t> tracked;
    const uint32_t n = std::min<uint32_t>(g_trackUsed.load(std::memory_order_acquire), (uint32_t)kMaxTrack);
    for (uint32_t i = 0; i < n; ++i) tracked.insert(g_track[i].base.load(std::memory_order_relaxed));
    for (auto it = watch.begin(); it != watch.end();) it = tracked.count(it->first) ? std::next(it) : watch.erase(it);
}

static void HeaderWatchLoop() {
    SetInternal(true);
    RegisterOwnStack();
    { std::lock_guard<std::mutex> lk(g_tidMx); g_internalTids.insert(GetCurrentThreadId()); }
    BYTE* page = static_cast<BYTE*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!page) {
        g_hdrJournal = false;
        Log("[!] header watcher: page alloc failed, header journal disabled");
        return;
    }
    AddOwn(reinterpret_cast<uintptr_t>(page));
    // Default timer resolution is ~15.6 ms; a high-resolution waitable timer (Win10 1803+) gets ~1 ms
    // without touching the global timer resolution.
    HANDLE timer = CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    const bool hiRes = timer != nullptr;
    if (!timer) timer = CreateWaitableTimerExW(nullptr, nullptr, 0, TIMER_ALL_ACCESS);
    if (timer) {
        LARGE_INTEGER due;
        due.QuadPart = -10000ll * cfg::kHdrPollMs;
        SetWaitableTimer(timer, &due, cfg::kHdrPollMs, nullptr, nullptr, FALSE);
    }
    Log(Fmt("[i] header watcher: polling tracked exec allocations every %d ms%s, journal -> %s", cfg::kHdrPollMs,
            hiRes ? "" : " (no high-res timer: effective ~15 ms)", g_hdrDir));
    std::unordered_map<uintptr_t, HdrWatch> watch;
    auto lastSweep = std::chrono::steady_clock::now();
    while (g_running) {
        if (timer) WaitForSingleObject(timer, 100);
        else Sleep(cfg::kHdrPollMs);
        PollTracked(page, watch);
        JournalPass();
        const auto now = std::chrono::steady_clock::now();
        if (now - lastSweep >= std::chrono::milliseconds(250)) { SweepHeaders(watch); lastSweep = now; }
    }
    JournalPass();
    if (timer) CloseHandle(timer);
}

// ============================================================================
// event printing
// ============================================================================
static void HandleEvent(const EventData& e) {
    const bool bad = e.originKind >= 2;
    const char* sev = bad ? "[SUSPECT ev]" : "[ev]";
    const std::string who = Fmt("tid=%lu origin=%s", e.tid, OriginStr(e).c_str());
    switch (e.type) {
        case Ev::Alloc:
            Log(Fmt("%s exec alloc %s size=0x%llX %s %s", sev, Hex(e.base).c_str(), (ull)e.size, ProtStr(e.prot), who.c_str()));
            break;
        case Ev::Protect:
            Log(Fmt("%s protect %s %s size=0x%llX %s -> %s %s", (bad || IsExec(e.prot)) ? "[SUSPECT ev]" : "[ev]",
                    e.regionType == 2 ? "mapped" : "private", Hex(e.base).c_str(), (ull)e.size, ProtStr(e.oldProt),
                    ProtStr(e.prot), who.c_str()));
            break;
        case Ev::ImageRwx:
            Log(Fmt("[SUSPECT ev] image memory made %s: %s size=0x%llX (was %s) - patching code? %s", ProtStr(e.prot),
                    DescribeAddr(e.base).c_str(), (ull)e.size, ProtStr(e.oldProt), who.c_str()));
            break;
        case Ev::Free:
        case Ev::Unmap: {
            std::string line = Fmt("[ev] tracked exec alloc %s (size 0x%llX) %s %s", Hex(e.extra).c_str(), (ull)e.extra2,
                                   e.type == Ev::Unmap ? "unmapped" : ((e.flags & MEM_RELEASE) ? "released" : "decommitted"),
                                   who.c_str());
            if (e.path[0]) line += " -> dumped " + Narrow(e.path) + (e.status ? " [header restored]" : "");
            Log(line);
            break;
        }
        case Ev::MapView:
            Log(Fmt("[SUSPECT ev] exec data view mapped %s size=0x%llX %s file=%s %s", Hex(e.base).c_str(), (ull)e.size,
                    ProtStr(e.prot), [&] { auto f = MappedFileDos(e.base); return f.empty() ? std::string("<pagefile-backed>") : Narrow(f); }().c_str(),
                    who.c_str()));
            break;
        case Ev::Thread: {
            const bool unbacked = e.regionType != 1;
            const bool ll = g_loadLibAddrs.count(e.base) != 0;
            Log(Fmt("%s thread %lu start=%s arg=%s flags=0x%lX %s", (unbacked || bad || ll) ? "[SUSPECT ev]" : "[ev]",
                    (DWORD)e.extra2, DescribeAddr(e.base).c_str(), Hex(e.extra).c_str(), e.flags, who.c_str()));
            break;
        }
        case Ev::DllLoad: {
            const std::wstring path = e.path;
            const ModClass c = Classify(path);
            ModClass oc = MC_Host;
            if (e.originKind == 1) oc = Classify(ModulePathOf(e.origin));
            const bool sus = c == MC_Other || bad;
            const bool show = sus || cfg::kVerbose || c == MC_Target || oc == MC_Target || oc == MC_Other;
            if (show)
                Log(Fmt("%s load [%s] %s @ %s size=0x%llX %s", sus ? "[SUSPECT LOAD]" : "[load]", ClassStr(c),
                        Narrow(path).c_str(), Hex(e.base).c_str(), (ull)e.size, who.c_str()));
            if (sus) QueueDump("dll_" + Narrow(FileNameW(path)), e.base, e.size, true);
            break;
        }
        case Ev::DllUnload:
            if (cfg::kVerbose || Classify(e.path) != MC_System)
                Log(Fmt("[ev] unload %s @ %s", Narrow(e.path).c_str(), Hex(e.base).c_str()));
            break;
        case Ev::RemoteAlloc:
        case Ev::RemoteProtect:
        case Ev::RemoteWrite:
        case Ev::RemoteThread:
        case Ev::RemoteMap: {
            static const char* names[] = {"alloc", "protect", "write", "thread", "map"};
            const int k = (int)e.type - (int)Ev::RemoteAlloc;
            Log(Fmt("[SUSPECT ev] REMOTE %s into pid %lu (%s) addr=%s size=0x%llX prot=%s %s", names[k], e.pid,
                    ProcName(e.pid).c_str(), Hex(e.base).c_str(), (ull)e.size, ProtStr(e.prot), who.c_str()));
            break;
        }
    }
}

static void DrainEvents() {
    if (g_ringHead.load(std::memory_order_acquire) > g_ringTail) g_lastMods = WalkLdr();
    EventData e;
    int n = 0;
    while (n < 2000 && PopEvent(e)) { HandleEvent(e); ++n; }
    static uint64_t reportedDrops = 0;
    if (g_ringDropped != reportedDrops) {
        Log(Fmt("[!] event ring overflowed, %llu events dropped", (ull)(g_ringDropped - reportedDrops)));
        reportedDrops = g_ringDropped;
    }
}

// ============================================================================
// snapshots
// ============================================================================
struct RegionInfo { uintptr_t base; std::size_t size; DWORD state, prot; };
struct AllocInfo {
    uintptr_t base = 0;
    DWORD type = 0;
    std::size_t span = 0, committed = 0, execBytes = 0, rwxBytes = 0;
    std::vector<RegionInfo> regions;
    uint64_t layoutHash = 0;
    bool imageLike = false;  // exec + non-exec committed regions with >= 2 distinct protections
};

static std::map<uintptr_t, AllocInfo> WalkVad() {
    std::map<uintptr_t, AllocInfo> out;
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    uintptr_t addr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    const uintptr_t end = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);
    MEMORY_BASIC_INFORMATION mbi{};
    while (addr < end && VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi))) {
        if (!mbi.RegionSize) break;
        if (mbi.State != MEM_FREE) {
            const uintptr_t ab = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
            AllocInfo& a = out[ab];
            a.base = ab;
            if (!a.type) a.type = mbi.Type;
            a.span += mbi.RegionSize;
            const uintptr_t rb = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            a.regions.push_back({rb, mbi.RegionSize, mbi.State, mbi.State == MEM_COMMIT ? mbi.Protect : 0});
            if (mbi.State == MEM_COMMIT) {
                a.committed += mbi.RegionSize;
                if (IsExec(mbi.Protect)) a.execBytes += mbi.RegionSize;
                if (IsRwx(mbi.Protect)) a.rwxBytes += mbi.RegionSize;
            }
            uint64_t rec[4] = {rb - ab, mbi.RegionSize, mbi.State, mbi.State == MEM_COMMIT ? mbi.Protect : 0};
            a.layoutHash = Hash64(reinterpret_cast<const BYTE*>(rec), sizeof(rec), a.layoutHash ^ 0x51ED);
        }
        addr = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    }
    for (auto& [b, a] : out) {
        std::set<DWORD> prots;
        bool ex = false, nonEx = false;
        for (auto& r : a.regions) {
            if (r.state != MEM_COMMIT) continue;
            prots.insert(r.prot & 0xFF);
            (IsExec(r.prot) ? ex : nonEx) = true;
        }
        a.imageLike = ex && nonEx && prots.size() >= 2;
    }
    return out;
}

static std::string LayoutStr(const AllocInfo& a, std::size_t maxParts = 8) {
    std::string s;
    std::size_t k = 0;
    for (auto& r : a.regions) {
        if (k++ == maxParts) { s += " ..."; break; }
        s += Fmt("+%llX:%s/0x%llX ", (ull)(r.base - a.base),
                 r.state == MEM_COMMIT ? ProtStr(r.prot) : "res", (ull)r.size);
    }
    return s;
}

// ============================================================================
// thread scan: start addresses + return addresses on stacks into "hot" (unbacked) ranges
// ============================================================================

struct ThreadHits { std::set<DWORD> start, stack; uintptr_t firstRet = 0; };

static std::map<std::size_t, ThreadHits> ScanThreads(const std::vector<Range>& hot) {
    std::map<std::size_t, ThreadHits> out;
    if (hot.empty() || !p_NtQueryInformationThread) return out;
    std::set<DWORD> skip;
    { std::lock_guard<std::mutex> lk(g_tidMx); skip = g_internalTids; }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    const DWORD pid = GetCurrentProcessId();
    for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te)) {
        if (te.th32OwnerProcessID != pid || skip.count(te.th32ThreadID)) continue;
        HANDLE h = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
        if (!h) continue;
        PVOID start = nullptr;
        std::size_t idx = 0;
        if (p_NtQueryInformationThread(h, 9 /*ThreadQuerySetWin32StartAddress*/, &start, sizeof(start), nullptr) >= 0 &&
            InRanges(hot, reinterpret_cast<uintptr_t>(start), &idx))
            out[idx].start.insert(te.th32ThreadID);
        ThreadBasicInfo tbi{};
        if (p_NtQueryInformationThread(h, 0 /*ThreadBasicInformation*/, &tbi, sizeof(tbi), nullptr) >= 0 && tbi.TebBaseAddress) {
            NT_TIB tib{};
            if (Rd(reinterpret_cast<uintptr_t>(tbi.TebBaseAddress), tib) && tib.StackBase > tib.StackLimit) {
                const uintptr_t lo = reinterpret_cast<uintptr_t>(tib.StackLimit);
                const uintptr_t hi = std::min<uintptr_t>(reinterpret_cast<uintptr_t>(tib.StackBase), lo + cfg::kMaxStackScan);
                for (uintptr_t cur = lo; cur < hi;) {
                    const std::size_t want = std::min<std::size_t>(kScratch, hi - cur);
                    std::size_t got = 0;
                    ReadMem(cur, g_scratch, want, &got);
                    for (std::size_t i = 0; i + 8 <= got; i += 8) {
                        uintptr_t v;
                        std::memcpy(&v, g_scratch + i, 8);
                        if (InRanges(hot, v, &idx) && LooksLikeRetAddr(v)) {
                            ThreadHits& th = out[idx];
                            th.stack.insert(te.th32ThreadID);
                            if (!th.firstRet) th.firstRet = v;
                        }
                    }
                    if (!got) break;
                    cur += want;
                }
            }
        }
        CloseHandle(h);
    }
    CloseHandle(snap);
    return out;
}

// ============================================================================
// API hash constants (ror13 / djb2 / fnv1a of export names) in unbacked exec memory
// ============================================================================
struct ApiHashEnt { uint8_t algo; uint32_t nameIdx; bool interesting; };
static std::unordered_map<uint32_t, ApiHashEnt> g_apiHash;
static std::vector<std::string> g_apiNames;
static std::vector<uint64_t> g_apiBloom(1024);  // 65536 bits
static const char* kAlgoNames[] = {"ror13", "djb2", "fnv1a"};

static uint32_t HRor13(const char* s) { uint32_t h = 0; for (; *s; ++s) { h = (h >> 13) | (h << 19); h += (uint8_t)*s; } return h; }
static uint32_t HDjb2(const char* s)  { uint32_t h = 5381; for (; *s; ++s) h = h * 33 + (uint8_t)*s; return h; }
static uint32_t HFnv1a(const char* s) { uint32_t h = 2166136261u; for (; *s; ++s) { h ^= (uint8_t)*s; h *= 16777619u; } return h; }

static void BuildApiHashes() {
    static const std::set<std::string> interesting = {
        "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "GetModuleHandleA",
        "GetModuleHandleW", "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx", "WriteProcessMemory",
        "CreateThread", "CreateRemoteThread", "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtCreateThreadEx",
        "NtMapViewOfSection", "NtCreateSection", "LdrLoadDll", "LdrGetProcedureAddress", "RtlAddFunctionTable"};
    for (const char* mod : {"ntdll.dll", "kernel32.dll", "kernelbase.dll"}) {
        const auto base = reinterpret_cast<const BYTE*>(GetModuleHandleA(mod));
        if (!base) continue;
        PeInfo pi;
        if (!ParsePe(base, 0x1000, pi, false)) continue;
        ForEachExport(base, pi.sizeOfImage, pi, true, [&](const std::string& name, DWORD) {
            const uint32_t idx = (uint32_t)g_apiNames.size();
            g_apiNames.push_back(name);
            const bool intr = interesting.count(name) != 0;
            const uint32_t hs[3] = {HRor13(name.c_str()), HDjb2(name.c_str()), HFnv1a(name.c_str())};
            for (uint8_t a = 0; a < 3; ++a) {
                const uint32_t h = hs[a];
                int zeroBytes = 0;
                for (int k = 0; k < 4; ++k) zeroBytes += ((h >> (k * 8)) & 0xFF) == 0;
                if (zeroBytes >= 2 || h == 0xFFFFFFFFu) continue;  // too common as a random constant
                if (g_apiHash.emplace(h, ApiHashEnt{a, idx, intr}).second) {
                    const uint32_t bit = (h ^ (h >> 16)) & 0xFFFF;
                    g_apiBloom[bit >> 6] |= 1ull << (bit & 63);
                }
            }
        });
    }
}

static void ApiHashScan(const AllocInfo& a, int& distinct, int& interestingHits, std::string& sample) {
    std::set<uint32_t> names, intr;
    std::map<uint32_t, uint8_t> algoOf;
    std::size_t scanned = 0;
    for (auto& r : a.regions) {
        if (r.state != MEM_COMMIT || !IsExec(r.prot) || !IsReadable(r.prot)) continue;
        for (std::size_t off = 0; off < r.size && scanned < cfg::kMaxApiHashScan; off += kScratch) {
            std::size_t got = 0;
            ReadMem(r.base + off, g_scratch, std::min(kScratch, r.size - off), &got);
            scanned += got;
            for (std::size_t i = 0; i + 4 <= got; ++i) {
                uint32_t v;
                std::memcpy(&v, g_scratch + i, 4);
                const uint32_t bit = (v ^ (v >> 16)) & 0xFFFF;
                if (!(g_apiBloom[bit >> 6] & (1ull << (bit & 63)))) continue;
                auto it = g_apiHash.find(v);
                if (it == g_apiHash.end()) continue;
                names.insert(it->second.nameIdx);
                algoOf[it->second.nameIdx] = it->second.algo;
                if (it->second.interesting) intr.insert(it->second.nameIdx);
            }
        }
    }
    distinct = (int)names.size();
    interestingHits = (int)intr.size();
    int k = 0;
    for (uint32_t idx : intr) {
        if (k++ == 5) break;
        sample += Fmt("%s%s:%s", sample.empty() ? "" : ",", kAlgoNames[algoOf[idx]], g_apiNames[idx].c_str());
    }
}

static bool ProbeDynFuncTable(const AllocInfo& a, uintptr_t& tableImageBase) {
    for (auto& r : a.regions) {
        if (r.state != MEM_COMMIT || !IsExec(r.prot)) continue;
        const std::size_t step = std::max<std::size_t>(0x40, r.size / 128);
        for (uintptr_t pc = r.base; pc < r.base + r.size; pc += step) {
            DWORD64 ib = 0;
            if (RtlLookupFunctionEntry((DWORD64)pc, &ib, nullptr)) { tableImageBase = (uintptr_t)ib; return true; }
        }
    }
    return false;
}

// ============================================================================
// unbacked exec candidates
// ============================================================================
struct CandState {
    bool announced = false, sawHeader = false, wipeLogged = false, hashInit = false, modified = false;
    int ticksAbove = 0, lastReported = -1, deepPts = 0;
    uint64_t contentHash = 0, layoutHash = 0;
    std::size_t committed = 0;
    std::string deepNotes;
    std::set<uintptr_t> embedded;  // embedded PE headers already announced
    bool reported() const { return lastReported >= 0; }
};
static std::map<uintptr_t, CandState> g_cands;

struct ContentPass {
    uint64_t hash = 0;
    std::size_t ptrHits = 0;
    bool zeroHeader = false, peAtBase = false;
    PeInfo pe;
    std::vector<uintptr_t> embedded;  // valid PE headers on page boundaries past the allocation base
};

static ContentPass ScanContent(const AllocInfo& a, const std::vector<Range>& modRanges) {
    ContentPass cp;
    cp.hash = 1469598103934665603ull;
    BYTE* hdr = g_scratch;  // first page check uses the scratch buffer, never the stack
    std::size_t got = 0;
    ReadMem(a.base, hdr, 0x1000, &got);
    if (got == 0x1000) {
        cp.zeroHeader = std::all_of(hdr, hdr + 0x1000, [](BYTE b) { return b == 0; });
        cp.peAtBase = ParsePe(hdr, got, cp.pe, false);
    }
    std::size_t hashed = 0, ptrScanned = 0;
    for (auto& r : a.regions) {
        if (r.state != MEM_COMMIT || !IsReadable(r.prot)) continue;
        for (std::size_t off = 0; off < r.size && hashed < cfg::kMaxHashScan; off += kScratch) {
            ReadMem(r.base + off, g_scratch, std::min(kScratch, r.size - off), &got);
            cp.hash = Hash64(g_scratch, got, cp.hash);
            hashed += got;
            // a mapper can place the image at an offset inside a bigger allocation (shellcode stub
            // first, image after): look for a header on every page boundary, not just the base
            for (std::size_t i = 0; i + 0x200 <= got && cp.embedded.size() < 8; i += 0x1000) {
                const uintptr_t at = r.base + off + i;
                if (at == a.base || g_scratch[i] != 'M' || g_scratch[i + 1] != 'Z') continue;
                PeInfo pi;
                if (ParsePe(g_scratch + i, std::min<std::size_t>(0x1000, got - i), pi, true)) cp.embedded.push_back(at);
            }
            if (ptrScanned < cfg::kMaxPtrScan) {
                for (std::size_t i = 0; i + 8 <= got; i += 8) {
                    uintptr_t v;
                    std::memcpy(&v, g_scratch + i, 8);
                    if (InRanges(modRanges, v)) ++cp.ptrHits;
                }
                ptrScanned += got;
            }
        }
    }
    return cp;
}

static void ScoreCandidates(const std::vector<const AllocInfo*>& cands, const std::vector<Range>& hot,
                            const std::map<std::size_t, ThreadHits>& th, const std::vector<Range>& modRanges, bool deep) {
    std::set<uintptr_t> seen;
    for (const AllocInfo* ap : cands) {
        const AllocInfo& a = *ap;
        seen.insert(a.base);
        CandState& cs = g_cands[a.base];
        const bool mapped = a.type == MEM_MAPPED;
        TrackAdd(a.base, a.span, kTrExec | (mapped ? (uint32_t)kTrMapped : 0u));

        const ContentPass cp = ScanContent(a, modRanges);
        if (cp.peAtBase) { cs.sawHeader = true; CacheHeader(a.base, kSrcScan); }
        const bool cachedHdr = CachedHeader(a.base) != nullptr;

        std::vector<std::pair<int, std::string>> sig;
        if (cp.peAtBase) sig.push_back({50, Fmt("pe_header(%s,SizeOfImage=0x%lX)", cp.pe.is64 ? "x64" : "x86", cp.pe.sizeOfImage)});
        if (!cp.peAtBase && (cs.sawHeader || cachedHdr)) {
            sig.push_back({40, "pe_header_WIPED"});
            if (!cs.wipeLogged) {
                Log(Fmt("[WIPE] PE header at %s was erased after it was seen (cached copy: %s)", Hex(a.base).c_str(),
                        cachedHdr ? "yes" : "no"));
                cs.wipeLogged = true;
            }
        }
        if (!cp.peAtBase && cp.zeroHeader) sig.push_back({15, "zeroed_first_page"});
        if (!cp.embedded.empty()) {
            sig.push_back({40, Fmt("embedded_pe_header(%zu, first +0x%llX)", cp.embedded.size(),
                                   (ull)(cp.embedded[0] - a.base))});
            for (uintptr_t at : cp.embedded) {
                if (!cs.embedded.insert(at).second) continue;
                CacheHeader(at, kSrcEmbedded);
                const BYTE* c = CachedHeader(at);
                PeInfo pi;
                if (!c || !ParsePe(c, 0x1000, pi, false)) continue;
                Log(Fmt("[PE HDR] embedded PE header at %s (alloc %s+0x%llX) ImageBase=%s SizeOfImage=0x%lX entry=+0x%lX",
                        Hex(at).c_str(), Hex(a.base).c_str(), (ull)(at - a.base), Hex((uintptr_t)pi.imageBase).c_str(),
                        pi.sizeOfImage, pi.entryRva));
                const std::size_t room = (std::size_t)(a.base + a.span - at);
                QueueDump("embedded_pe", at, std::min<std::size_t>(pi.sizeOfImage, room), true);
            }
        }
        if (cp.ptrHits >= cfg::kHighIatHits) sig.push_back({30, Fmt("module_ptrs=%zu", cp.ptrHits)});
        else if (cp.ptrHits >= cfg::kMinIatHits) sig.push_back({15, Fmt("module_ptrs=%zu", cp.ptrHits)});
        if (a.imageLike) sig.push_back({20, "image_like_layout"});
        if (a.rwxBytes) sig.push_back({10, Fmt("rwx=0x%llX", (ull)a.rwxBytes)});
        if (mapped) {
            const std::wstring f = MappedFileDos(a.base);
            sig.push_back({15, f.empty() ? "exec_view(pagefile-backed)" : "exec_view(" + Narrow(FileNameW(f)) + ")"});
        }
        std::size_t hi = 0;
        if (InRanges(hot, a.base, &hi)) {
            auto it = th.find(hi);
            if (it != th.end()) {
                if (!it->second.start.empty()) {
                    std::string t;
                    for (DWORD tid : it->second.start) t += Fmt("%s%lu", t.empty() ? "" : ",", tid);
                    sig.push_back({40, "thread_start(tid " + t + ")"});
                }
                if (!it->second.stack.empty()) {
                    std::string t;
                    for (DWORD tid : it->second.stack) t += Fmt("%s%lu", t.empty() ? "" : ",", tid);
                    sig.push_back({30, "stack_retaddr(tid " + t + " @" + Hex(it->second.firstRet) + ")"});
                }
            }
        }
        if (cs.hashInit && cp.hash != cs.contentHash) cs.modified = true;
        if (cs.modified) sig.push_back({10, "content_changed"});

        if (deep) {
            cs.deepPts = 0;
            cs.deepNotes.clear();
            uintptr_t tib = 0;
            if (ProbeDynFuncTable(a, tib)) { cs.deepPts += 25; cs.deepNotes += "unwind_table_registered "; }
            int distinct = 0, intr = 0;
            std::string sample;
            ApiHashScan(a, distinct, intr, sample);
            if (intr >= 2 && distinct >= 4) { cs.deepPts += 25; cs.deepNotes += Fmt("api_hashes=%d{%s} ", distinct, sample.c_str()); }
            for (auto& r : a.regions) {
                if (r.state != MEM_COMMIT || !IsExec(r.prot) || !IsReadable(r.prot)) continue;
                std::size_t got = 0;
                ReadMem(r.base, g_scratch, std::min(kScratch, r.size), &got);
                const double ent = Entropy(g_scratch, got);
                if (ent > 7.2) { cs.deepPts += 5; cs.deepNotes += Fmt("exec_entropy=%.2f ", ent); }
                break;
            }
        }
        if (cs.deepPts) sig.push_back({cs.deepPts, cs.deepNotes});

        int score = 0;
        std::string why;
        for (auto& [pts, what] : sig) { score += pts; why += Fmt("%s(+%d) ", what.c_str(), pts); }

        // size / layout drift
        if (cs.hashInit && (a.committed != cs.committed || a.layoutHash != cs.layoutHash))
            Log(Fmt("[~] exec alloc %s changed: committed 0x%llX -> 0x%llX  layout: %s", Hex(a.base).c_str(),
                    (ull)cs.committed, (ull)a.committed, LayoutStr(a).c_str()));
        cs.committed = a.committed;
        cs.layoutHash = a.layoutHash;
        cs.contentHash = cp.hash;
        cs.hashInit = true;

        if (!cs.announced) {
            Log(Fmt("[+] exec %s alloc %s span=0x%llX exec=0x%llX score=%d  %s| %s", mapped ? "mapped" : "private",
                    Hex(a.base).c_str(), (ull)a.span, (ull)a.execBytes, score, why.c_str(), LayoutStr(a, 4).c_str()));
            cs.announced = true;
        }

        if (score >= cfg::kReportScore) ++cs.ticksAbove; else cs.ticksAbove = 0;
        const bool due = score >= cfg::kInstantScore || cs.ticksAbove >= cfg::kPersistTicks;
        const bool escalate = cs.reported() && score >= cs.lastReported + cfg::kRescoreDelta;
        if ((due && !cs.reported()) || escalate) {
            Log(Fmt("[SUSPECT EXEC] %s alloc %s span=0x%llX commit=0x%llX exec=0x%llX score=%d :: %s",
                    mapped ? "mapped" : "private", Hex(a.base).c_str(), (ull)a.span, (ull)a.committed, (ull)a.execBytes,
                    score, why.c_str()));
            if (!cs.reported() && !cp.peAtBase && !cachedHdr && cp.embedded.empty())
                JournalInferred(a.base, a.span, score);
            cs.lastReported = score;
            const bool imgLayout = cp.peAtBase || cachedHdr;
            QueueDump(cp.peAtBase ? "mapped_pe" : (cachedHdr ? "wiped_pe" : "suspect_exec"), a.base, a.span, imgLayout, escalate);
            if (imgLayout) {
                const int ti = TrackFind(a.base);
                if (ti >= 0) g_track[ti].flags.fetch_or(kTrImage);
            }
        }
    }
    for (auto it = g_cands.begin(); it != g_cands.end();) {
        if (seen.count(it->first)) { ++it; continue; }
        if (it->second.announced) Log("[-] exec alloc gone " + Hex(it->first) + (it->second.reported() ? " (was SUSPECT)" : ""));
        { std::lock_guard<std::mutex> lk(g_pendMx); g_dumped.erase(it->first); }
        UncacheHeader(it->first);
        it = g_cands.erase(it);
    }
}

// ============================================================================
// image checks: VAD vs PEB lists, sizes, headers, entry point, backing file, layout drift
// ============================================================================
struct ImgState {
    int unlistedTicks = 0, partialTicks = 0, seenTicks = 0;
    bool repUnlisted = false, repPartial = false, repInit = false, repWipe = false, repSize = false, repPath = false, repEntry = false;
    uint64_t layout = 0;
};
static std::map<uintptr_t, ImgState> g_imgs;

static std::string ThreadNote(const std::vector<Range>& hot, const std::map<std::size_t, ThreadHits>& th, uintptr_t base) {
    std::size_t hi = 0;
    if (!InRanges(hot, base, &hi)) return "";
    auto it = th.find(hi);
    if (it == th.end()) return "";
    return Fmt(" threads: %zu start here, %zu with return addresses here", it->second.start.size(), it->second.stack.size());
}

static void CheckImages(const std::map<uintptr_t, AllocInfo>& allocs, const std::map<uintptr_t, ModuleInfo>& mods,
                        const std::vector<Range>& hot, const std::map<std::size_t, ThreadHits>& th) {
    std::set<uintptr_t> seen;
    BYTE* page = g_scratch;
    for (auto& [b, a] : allocs) {
        if (a.type != MEM_IMAGE) continue;
        seen.insert(b);
        ImgState& st = g_imgs[b];
        ++st.seenTicks;
        auto mit = mods.find(b);
        const std::wstring mapped = MappedFileDos(b);

        if (mit == mods.end()) {
            const bool resourceOnly = a.execBytes == 0 ||
                (mapped.size() > 4 && mapped.compare(mapped.size() - 4, 4, L".mui") == 0);
            if (resourceOnly) continue;
            if (++st.unlistedTicks >= 3 && !st.repUnlisted) {
                Log(Fmt("[SUSPECT IMAGE] image mapped at %s but in NO loader list (manual SEC_IMAGE map / fully unlinked) "
                        "span=0x%llX exec=0x%llX file=%s%s", Hex(b).c_str(), (ull)a.span, (ull)a.execBytes,
                        mapped.empty() ? "<none>" : Narrow(mapped).c_str(), ThreadNote(hot, th, b).c_str()));
                st.repUnlisted = true;
                TrackAdd(b, a.span, kTrExec | kTrImage);
                CacheHeader(b, kSrcUnlisted);
                QueueDump("unlisted_image", b, a.span, true);
            }
            continue;
        }
        st.unlistedTicks = 0;
        const ModuleInfo& m = mit->second;
        const std::string nm = Narrow(m.name.empty() ? FileNameW(m.path) : m.name);

        // partial unlinking. load/memory order are what unlinkers hit; init order is only
        // informative (a DllMain that never returns also leaves you out of it, and the exe is never in it)
        if ((m.lists & 3) != 3) {
            if (++st.partialTicks >= 3 && !st.repPartial) {
                Log(Fmt("[SUSPECT IMAGE] %s @ %s partially unlinked: load=%d mem=%d init=%d", nm.c_str(), Hex(b).c_str(),
                        !!(m.lists & 1), !!(m.lists & 2), !!(m.lists & 4)));
                st.repPartial = true;
            }
        } else {
            st.partialTicks = 0;
            if (b != g_exeBase && !(m.lists & 4) && st.seenTicks >= 20 && !st.repInit) {
                Log(Fmt("[~] %s not in init-order list after %d ticks (DllMain stuck, or unlinked from that list only)",
                        nm.c_str(), st.seenTicks));
                st.repInit = true;
            }
        }

        PeInfo hp;
        const bool hdrOk = ReadHeaderPage(b, page, &hp);
        if (!hdrOk && !st.repWipe && st.seenTicks >= 2) {
            Log(Fmt("[SUSPECT IMAGE] %s @ %s: PE header is gone (wiped after load)%s", nm.c_str(), Hex(b).c_str(),
                    CachedHeader(b) ? " - cached copy available" : ""));
            st.repWipe = true;
            QueueDump("hdrwiped_" + nm, b, m.ldrSize ? m.ldrSize : a.span, true);
        }

        if (hdrOk && !st.repSize) {
            const ull pg = 0xFFF;
            const ull hdrSz = ((ull)hp.sizeOfImage + pg) & ~pg, ldrSz = ((ull)m.ldrSize + pg) & ~pg, vadSz = a.span;
            if (hdrSz != ldrSz || ldrSz != vadSz) {
                Log(Fmt("[SUSPECT IMAGE] %s @ %s SizeOfImage mismatch: header=0x%llX LDR=0x%llX VAD=0x%llX", nm.c_str(),
                        Hex(b).c_str(), hdrSz, ldrSz, vadSz));
                st.repSize = true;
            }
        }

        if (!st.repEntry && m.entry) {
            const bool outside = m.entry < b || m.entry >= b + std::max<std::size_t>(m.ldrSize, a.span);
            const bool differs = hdrOk && hp.entryRva && m.entry != b + hp.entryRva;
            if (outside || differs) {
                Log(Fmt("[SUSPECT IMAGE] %s LDR EntryPoint %s %s (header says %s)", nm.c_str(),
                        outside ? "points OUTSIDE the image:" : "differs from header:", DescribeAddr(m.entry).c_str(),
                        hdrOk ? Hex(b + hp.entryRva).c_str() : "?"));
                st.repEntry = true;
            }
        }

        if (!st.repPath && !mapped.empty() && !m.path.empty()) {
            const std::wstring lp = LowerW(StripNtPrefix(m.path));
            if (lp != mapped) {
                const bool nameDiff = FileNameW(lp) != FileNameW(mapped);
                Log(Fmt("%s %s: LDR path %s but VAD maps %s", nameDiff ? "[SUSPECT IMAGE]" : "[~]", nm.c_str(),
                        Narrow(m.path).c_str(), Narrow(mapped).c_str()));
                st.repPath = true;
            }
        } else if (!st.repPath && mapped.empty() && st.seenTicks >= 2) {
            Log(Fmt("[SUSPECT IMAGE] %s @ %s has no backing file (deleted / transacted / phantom section)", nm.c_str(), Hex(b).c_str()));
            st.repPath = true;
        }

        if (st.seenTicks >= 3 && st.layout && st.layout != a.layoutHash)
            Log(Fmt("[~] %s protection layout changed%s: %s", nm.c_str(), a.rwxBytes ? " (has RWX now)" : "",
                    LayoutStr(a, 12).c_str()));
        if (st.seenTicks >= 2) st.layout = a.layoutHash;
    }
    for (auto it = g_imgs.begin(); it != g_imgs.end();)
        it = seen.count(it->first) ? std::next(it) : g_imgs.erase(it);
}

// ============================================================================
// integrity: exec sections vs the file on disk (relocations applied)
// ============================================================================
struct SecRec { DWORD rva = 0, len = 0; std::string name; uint64_t hash = 0; };
struct IntegState { bool done = false, failed = false; std::vector<SecRec> secs; std::vector<Range> excl; };
static std::map<uintptr_t, IntegState> g_integ;

static void MaskChunk(BYTE* p, uintptr_t chunkRva, std::size_t n, const std::vector<Range>& excl) {
    for (auto& [lo, hi] : excl) {
        const uintptr_t a = std::max<uintptr_t>(lo, chunkRva), b = std::min<uintptr_t>(hi, chunkRva + n);
        if (a < b) std::memset(p + (a - chunkRva), 0, b - a);
    }
}

static uint64_t HashLiveSection(uintptr_t base, const SecRec& s, const std::vector<Range>& excl) {
    uint64_t h = 0xC0FFEE;
    for (std::size_t off = 0; off < s.len; off += kScratch) {
        const std::size_t n = std::min<std::size_t>(kScratch, s.len - off);
        std::size_t got = 0;
        ReadMem(base + s.rva + off, g_scratch, n, &got);
        if (got < n) std::memset(g_scratch + got, 0, n - got);
        MaskChunk(g_scratch, s.rva + off, n, excl);
        h = Hash64(g_scratch, n, h);
    }
    return h;
}

static std::string DecodeJmp(uintptr_t addr, const BYTE* b, std::size_t n) {
    uintptr_t t = 0;
    if (n >= 5 && b[0] == 0xE9) { int32_t r; std::memcpy(&r, b + 1, 4); t = addr + 5 + r; return "jmp -> " + DescribeAddr(t); }
    if (n >= 6 && b[0] == 0xFF && b[1] == 0x25) {
        int32_t d; std::memcpy(&d, b + 2, 4);
        if (d == 0 && n >= 14) std::memcpy(&t, b + 6, 8); else Rd(addr + 6 + d, t);
        return "jmp [rip] -> " + DescribeAddr(t);
    }
    if (n >= 12 && b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) {
        std::memcpy(&t, b + 2, 8); return "mov rax,imm64; jmp rax -> " + DescribeAddr(t);
    }
    if (n >= 6 && b[0] == 0x68 && b[5] == 0xC3) { uint32_t v; std::memcpy(&v, b + 1, 4); return "push/ret -> " + DescribeAddr(v); }
    if (n >= 1 && b[0] == 0xCC) return "int3 (breakpoint hook)";
    return "";
}

static void DiffAgainstDisk(const ModuleInfo& m, IntegState& st, bool isRecheck) {
    const std::string nm = Narrow(m.name.empty() ? FileNameW(m.path) : m.name);
    HANDLE f = CreateFileW(StripNtPrefix(m.path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) { st.failed = true; return; }
    LARGE_INTEGER sz{};
    GetFileSizeEx(f, &sz);
    if (sz.QuadPart <= 0 || sz.QuadPart > (512ll << 20)) { CloseHandle(f); st.failed = true; return; }
    OwnBuf fb((std::size_t)sz.QuadPart);
    std::size_t total = 0;
    while (fb.p && total < fb.n) {
        DWORD r = 0;
        if (!ReadFile(f, fb.p + total, (DWORD)std::min<std::size_t>(fb.n - total, 64u << 20), &r, nullptr) || !r) break;
        total += r;
    }
    CloseHandle(f);
    PeInfo fp;
    if (!fb.p || total != fb.n || !ParsePe(fb.p, fb.n, fp, false)) { st.failed = true; return; }
    ApplyRelocs(fb.p, fb.n, fp, (int64_t)(m.base - fp.imageBase));

    st.excl.clear();
    const auto& iat = fp.dirs[IMAGE_DIRECTORY_ENTRY_IAT];
    if (iat.VirtualAddress && iat.Size) st.excl.emplace_back(iat.VirtualAddress, iat.VirtualAddress + iat.Size);
    for (auto& h : g_hooks)
        if (h.stub >= m.base && h.stub < m.base + m.ldrSize) st.excl.emplace_back(h.stub - m.base, h.stub - m.base + 12);

    std::vector<std::pair<DWORD, std::string>> exports;
    ForEachExport(fb.p, fb.n, fp, false, [&](const std::string& n, DWORD rva) { exports.emplace_back(rva, n); });
    std::sort(exports.begin(), exports.end());
    auto nearestExport = [&](DWORD rva, bool& atStart) -> std::string {
        atStart = false;
        auto it = std::upper_bound(exports.begin(), exports.end(), std::make_pair(rva, std::string("\xff")));
        if (it == exports.begin()) return "";
        --it;
        atStart = rva - it->first < 16;
        return it->second + Fmt("+0x%lX", rva - it->first);
    };

    st.secs.clear();
    for (auto& s : fp.secs) {
        if (!(s.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        DWORD len = s.Misc.VirtualSize ? std::min<DWORD>(s.Misc.VirtualSize, s.SizeOfRawData) : s.SizeOfRawData;
        if ((std::size_t)s.PointerToRawData + len > fb.n) len = (DWORD)(fb.n > s.PointerToRawData ? fb.n - s.PointerToRawData : 0);
        if (!len) continue;
        SecRec rec;
        rec.rva = s.VirtualAddress;
        rec.len = len;
        rec.name = SecName(s);

        BYTE* fileSec = fb.p + s.PointerToRawData;
        MaskChunk(fileSec, rec.rva, len, st.excl);
        struct Run { DWORD rva; DWORD len; };
        std::vector<Run> runs;
        std::size_t diff = 0;
        uint64_t h = 0xC0FFEE;
        for (std::size_t off = 0; off < len; off += kScratch) {
            const std::size_t n = std::min<std::size_t>(kScratch, len - off);
            std::size_t got = 0;
            ReadMem(m.base + rec.rva + off, g_scratch, n, &got);
            if (got < n) std::memset(g_scratch + got, 0, n - got);
            MaskChunk(g_scratch, rec.rva + off, n, st.excl);
            h = Hash64(g_scratch, n, h);
            for (std::size_t i = 0; i < n; ++i) {
                if (g_scratch[i] == fileSec[off + i]) continue;
                ++diff;
                const DWORD rva = (DWORD)(rec.rva + off + i);
                if (!runs.empty() && rva <= runs.back().rva + runs.back().len + 16) runs.back().len = rva - runs.back().rva + 1;
                else if (runs.size() < 4096) runs.push_back({rva, 1});
            }
        }
        rec.hash = h;
        st.secs.push_back(rec);

        // tiny diffs only count when they sit on an export and decode as a jump/int3 (an inline hook)
        bool exportHit = false;
        for (auto& r : runs) {
            bool at;
            nearestExport(r.rva, at);
            if (!at) continue;
            BYTE cur[16] = {};
            ReadMem(m.base + r.rva, cur, sizeof(cur));
            if (!DecodeJmp(m.base + r.rva, cur, sizeof(cur)).empty()) { exportHit = true; break; }
        }
        if (diff < cfg::kStompMinDiff && !exportHit) continue;

        const double pct = 100.0 * (double)diff / (double)len;
        Log(Fmt("[SUSPECT PATCH] %s %s: %zu bytes differ from disk in %zu run(s) (%.1f%% of section)%s", nm.c_str(),
                rec.name.c_str(), diff, runs.size(), pct, isRecheck ? " [changed since last deep scan]" : ""));
        for (std::size_t k = 0; k < runs.size() && k < 8; ++k) {
            const uintptr_t at = m.base + runs[k].rva;
            BYTE cur[16] = {};
            ReadMem(at, cur, sizeof(cur));
            std::string bytes;
            for (int i = 0; i < 12; ++i) bytes += Fmt("%02X ", cur[i]);
            bool atStart;
            const std::string ex = nearestExport(runs[k].rva, atStart);
            const std::string dj = DecodeJmp(at, cur, sizeof(cur));
            Log(Fmt("      %s len=%lu %s%s| %s%s", Hex(at).c_str(), runs[k].len, ex.empty() ? "" : ("@ " + ex + " ").c_str(),
                    atStart ? "[EXPORT START] " : "", bytes.c_str(), dj.empty() ? "" : (" => " + dj).c_str()));
        }
        if (runs.size() > 8) Log(Fmt("      ... %zu more runs", runs.size() - 8));
        if (pct > 50.0) {
            Log("      section mostly differs: self-decrypted / packed / stomped");
            QueueDump("modified_" + nm, m.base, m.ldrSize, true, isRecheck);
        }
    }
    st.done = true;
}

static void IntegrityPass(const std::map<uintptr_t, ModuleInfo>& mods) {
    int fresh = 0, failed = 0;
    for (auto& [b, m] : mods) {
        if (b == g_exeBase || m.path.empty()) continue;
        IntegState& st = g_integ[b];
        if (st.failed) continue;
        if (!st.done) {
            DiffAgainstDisk(m, st, false);
            ++fresh;
            if (st.failed) { ++failed; Log("[i] integrity: couldn't read " + Narrow(m.path) + " from disk"); }
            continue;
        }
        bool changed = false;
        for (auto& s : st.secs)
            if (HashLiveSection(b, s, st.excl) != s.hash) { changed = true; break; }
        if (changed) {
            Log("[~] code in " + Narrow(m.name) + " changed since last deep scan, re-diffing against disk");
            DiffAgainstDisk(m, st, true);
        }
    }
    if (fresh) Log(Fmt("[i] integrity: %d new module(s) diffed against disk (%d unreadable)", fresh, failed));
    for (auto it = g_integ.begin(); it != g_integ.end();) it = mods.count(it->first) ? std::next(it) : g_integ.erase(it);
}

// ============================================================================
// raw PE buffers (decrypted payload sitting in heap / RW memory / target image data)
// ============================================================================
static std::set<uintptr_t> g_rawSeen;

static void RawScanRange(uintptr_t start, std::size_t len, uintptr_t allocBase, const char* where, std::size_t& budget) {
    for (std::size_t off = 0; off < len && budget;) {
        const std::size_t want = std::min({kScratch, len - off, budget});
        std::size_t got = 0;
        ReadMem(start + off, g_scratch, want, &got);
        budget -= std::min(budget, want);
        if (!got) break;
        for (std::size_t i = 0; i + 0x40 <= got; i += 16) {
            if (g_scratch[i] != 'M' || g_scratch[i + 1] != 'Z') continue;
            const uintptr_t at = start + off + i;
            if (g_rawSeen.count(at)) continue;
            BYTE hdr[0x1000];  // monitor stack is registered as own, so this copy can't self-trigger
            std::size_t hg = 0;
            ReadMem(at, hdr, sizeof(hdr), &hg);
            PeInfo pi;
            if (hg < 0x200 || !ParsePe(hdr, hg, pi, true)) continue;
            g_rawSeen.insert(at);
            bool fileLayout = false;
            std::size_t rawSize = pi.sizeOfHeaders;
            for (auto& s : pi.secs) {
                if (s.SizeOfRawData && s.PointerToRawData != s.VirtualAddress) fileLayout = true;
                rawSize = std::max<std::size_t>(rawSize, (std::size_t)s.PointerToRawData + s.SizeOfRawData);
            }
            const std::size_t avail = len - (off + i);
            std::size_t dumpSize = fileLayout ? rawSize : pi.sizeOfImage;
            const bool truncated = dumpSize > avail;
            dumpSize = std::min(dumpSize, avail);
            Log(Fmt("[RAW PE] %s-layout %s PE in %s at %s (alloc %s+0x%llX) sections=%u %s=0x%llX ts=0x%08lX%s",
                    fileLayout ? "file" : "mapped", pi.is64 ? "x64" : "x86", where, Hex(at).c_str(), Hex(allocBase).c_str(),
                    (ull)(at - allocBase), pi.nsec, fileLayout ? "rawSize" : "SizeOfImage", (ull)dumpSize, pi.timeStamp,
                    truncated ? " [TRUNCATED by region end]" : ""));
            QueueDump(fileLayout ? "raw_pe_file" : "raw_pe_mapped", at, dumpSize, !fileLayout);
        }
        off += want;
    }
}

static void RawPeScan(const std::map<uintptr_t, AllocInfo>& allocs, const std::map<uintptr_t, ModuleInfo>& mods) {
    for (auto it = g_rawSeen.begin(); it != g_rawSeen.end();) {  // forget buffers that went away
        WORD mz = 0;
        it = (Rd(*it, mz) && mz == IMAGE_DOS_SIGNATURE) ? std::next(it) : g_rawSeen.erase(it);
    }
    std::size_t budget = cfg::kRawScanTotal;
    for (auto& [b, a] : allocs) {
        if (!budget) break;
        if (IsOwn(b)) continue;
        const char* where = nullptr;
        uintptr_t skipBelow = 0;
        if (a.type == MEM_PRIVATE && !a.execBytes) where = "private RW memory";
        else if (a.type == MEM_MAPPED && !a.execBytes) {
            bool writable = false;
            for (auto& r : a.regions) writable |= (r.prot & (PAGE_READWRITE | PAGE_WRITECOPY)) != 0;
            if (!writable || !MappedFileDos(b).empty()) continue;
            where = "pagefile-backed shared view";
        } else if (a.type == MEM_IMAGE) {
            auto mit = mods.find(b);
            if (mit == mods.end() || Classify(mit->second.path) != MC_Target) continue;
            where = "target image body";
            skipBelow = b + 0x1000;  // its own header isn't news
        } else {
            continue;
        }
        if (a.committed > cfg::kRawScanRegionMax) continue;
        for (auto& r : a.regions) {
            if (r.state != MEM_COMMIT || !IsReadable(r.prot) || (r.prot & PAGE_GUARD)) continue;
            uintptr_t s = r.base;
            std::size_t n = r.size;
            if (s < skipBelow) { const std::size_t cut = std::min<std::size_t>(n, skipBelow - s); s += cut; n -= cut; }
            if (n) RawScanRange(s, n, b, where, budget);
        }
    }
}

// ============================================================================
// monitor
// ============================================================================
static long long g_lastPrivate = -1;

static void MemCounters() {
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    pmc.cb = sizeof(pmc);
    if (!GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) return;
    const long long priv = (long long)pmc.PrivateUsage;
    if (g_lastPrivate >= 0 && std::llabs(priv - g_lastPrivate) >= cfg::kPrivDeltaWarn)
        Log(Fmt("[mem] private bytes %+lld MB -> %lld MB", (priv - g_lastPrivate) >> 20, priv >> 20));
    g_lastPrivate = priv;
}

static void ListState() {
    Log(Fmt("[i] ---- %zu exec candidate(s), %zu image(s) tracked ----", g_cands.size(), g_imgs.size()));
    for (auto& [b, c] : g_cands)
        Log(Fmt("    %s  reported=%s lastScore=%d modified=%s header=%s", Hex(b).c_str(), c.reported() ? "yes" : "no",
                c.lastReported, c.modified ? "yes" : "no", c.sawHeader ? "seen" : "no"));
    std::lock_guard<std::mutex> lk(g_pendMx);
    Log(Fmt("    pending dumps: %zu  autodump=%s  dump-on-free=%s", g_pending.size(), g_autoDump ? "on" : "off",
            g_dumpOnFree ? "on" : "off"));
}

static void ScanTick(bool deep) {
    const auto mods = WalkLdr();
    g_lastMods = mods;
    std::vector<Range> modRanges;
    for (auto& [b, m] : mods) modRanges.emplace_back(b, b + m.ldrSize);
    const auto allocs = WalkVad();
    MemCounters();

    std::vector<const AllocInfo*> cands;
    std::vector<Range> hot;
    for (auto& [b, a] : allocs) {
        if (!a.execBytes || IsOwn(b)) continue;
        if (a.type == MEM_IMAGE) {
            if (!mods.count(b)) hot.emplace_back(b, b + a.span);  // unlisted image: count thread hits too
            continue;
        }
        cands.push_back(&a);
        hot.emplace_back(b, b + a.span);
    }
    std::sort(hot.begin(), hot.end());
    const auto th = ScanThreads(hot);

    ScoreCandidates(cands, hot, th, modRanges, deep);
    CheckImages(allocs, mods, hot, th);
    if (deep) {
        IntegrityPass(mods);
        RawPeScan(allocs, mods);
    }
}

static void MonitorLoop() {
    SetInternal(true);
    RegisterOwnStack();
    { std::lock_guard<std::mutex> lk(g_tidMx); g_internalTids.insert(GetCurrentThreadId()); }
    int tick = 0;
    auto next = std::chrono::steady_clock::now();
    while (g_running) {
        DrainEvents();
        if (g_wantList.exchange(false)) ListState();
        const auto now = std::chrono::steady_clock::now();
        const bool forced = g_forceDeep.exchange(false);
        if (now >= next || forced) {
            const bool deep = forced || tick % cfg::kDeepEvery == 0;
            if (forced) Log("[i] forced deep scan...");
            ScanTick(deep);
            ++tick;
            next = std::chrono::steady_clock::now() + std::chrono::milliseconds(cfg::kIntervalMs);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(cfg::kEventPollMs));
    }
    DrainEvents();
}

static void KeyLoop() {
    SetInternal(true);
    RegisterOwnStack();
    { std::lock_guard<std::mutex> lk(g_tidMx); g_internalTids.insert(GetCurrentThreadId()); }
    while (g_running) {
        if (_kbhit()) {
            const int ch = _getch();
            switch (ch) {
                case 'd': case 'D': {
                    std::vector<PendingDump> batch;
                    {
                        std::lock_guard<std::mutex> lk(g_pendMx);
                        batch.swap(g_pending);
                        for (auto& p : batch) g_dumped.insert(p.base);
                    }
                    if (batch.empty()) Log("[i] nothing pending");
                    for (auto& p : batch) WriteDumpNow(p);
                    break;
                }
                case 'a': case 'A': g_autoDump = !g_autoDump; Log(std::string("[i] auto-dump ") + (g_autoDump ? "ON" : "off")); break;
                case 'f': case 'F': g_dumpOnFree = !g_dumpOnFree; Log(std::string("[i] dump-on-free ") + (g_dumpOnFree ? "ON" : "off")); break;
                case 's': case 'S': g_forceDeep = true; break;
                case 't': case 'T': g_wantList = true; break;
                case 'h': case 'H': case '?':
                    Log("[i] keys: d=dump pending  a=auto-dump  f=dump-on-free  s=deep scan now  t=list state  q/Enter=quit");
                    break;
                case '\r': case '\n': case 'q': case 'Q':
                    Log("[i] exit requested");
                    g_running = false;
                    break;
                default: break;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

// ============================================================================
// main
// ============================================================================
static void Fatal(const std::string& msg) {
    Log("[FATAL] " + msg);
    std::fputs("press any key...\n", stdout);
    _getch();
    TerminateProcess(GetCurrentProcess(), 1);
}

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);
    std::string listFile = "dlls.txt";
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--nohooks") cfg::kHooks = false;
        else if (a == "--verbose") cfg::kVerbose = true;
        else if (a == "--autodump") g_autoDump = true;
        else if (a.rfind("--interval=", 0) == 0) cfg::kIntervalMs = std::max(50, std::atoi(a.c_str() + 11));
        else if (a.rfind("--list=", 0) == 0) listFile = a.substr(7);
    }

    g_tlsIdx = TlsAlloc();
    if (g_tlsIdx == TLS_OUT_OF_INDEXES || g_tlsIdx >= 64) {
        std::fprintf(stderr, "TLS index %lu unusable\n", g_tlsIdx);
        return 1;
    }
    SetInternal(true);
    RegisterOwnStack();

    g_logFile.open("memwatch.log", std::ios::out | std::ios::trunc);
    CreateDirectoryA("dumps", nullptr);
    GetFullPathNameA("dumps", MAX_PATH, g_dumpDir, nullptr);
    CreateDirectoryA("dumps\\headers", nullptr);
    GetFullPathNameA("dumps\\headers", MAX_PATH, g_hdrDir, nullptr);

    g_ntdll = GetModuleHandleW(L"ntdll.dll");
    g_exeBase = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    p_NtQueryInformationThread = NtProc<PFN_NtQueryInformationThread>("NtQueryInformationThread");
    p_LdrRegisterDllNotification = NtProc<PFN_LdrRegisterDllNotification>("LdrRegisterDllNotification");
    p_LdrUnregisterDllNotification = NtProc<PFN_LdrUnregisterDllNotification>("LdrUnregisterDllNotification");

    {
        wchar_t wd[MAX_PATH] = {};
        GetWindowsDirectoryW(wd, MAX_PATH);
        std::wstring w = LowerW(wd);
        if (!w.empty() && w.back() != L'\\') w += L'\\';
        wcsncpy_s(g_winDir, w.c_str(), MAX_PATH - 1);
        g_winDirLen = std::wcslen(g_winDir);
        wchar_t hp[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, hp, MAX_PATH);
        g_hostPathLower = LowerW(hp);
        std::wstring gd = LowerW(Widen(cfg::kSearchDir));
        const auto k = gd.find(L"\\game\\");
        g_gameRootLower = k == std::wstring::npos ? gd : gd.substr(0, k + 1);
        const auto sk = gd.find(L"\\steamapps\\");
        if (sk != std::wstring::npos) g_steamRootLower = gd.substr(0, sk + 1);
    }
    BuildDevMap();

    g_scratch = static_cast<BYTE*>(VirtualAlloc(nullptr, kScratch, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!g_scratch) Fatal("scratch alloc failed");
    AddOwn(reinterpret_cast<uintptr_t>(g_scratch));

    // modules already present: host + Windows
    for (auto& [b, m] : WalkLdr()) {
        const bool plumbing = b == g_exeBase || IsSystemPath(m.path.c_str(), m.path.size());
        ModInsert(b, b + m.ldrSize, plumbing);
    }
    for (const char* mod : {"kernel32.dll", "kernelbase.dll"}) {
        HMODULE h = GetModuleHandleA(mod);
        for (const char* fn : {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"})
            if (auto p = GetProcAddress(h, fn)) g_loadLibAddrs.insert(reinterpret_cast<uintptr_t>(p));
    }
    if (auto p = GetProcAddress(g_ntdll, "LdrLoadDll")) g_loadLibAddrs.insert(reinterpret_cast<uintptr_t>(p));
    BuildApiHashes();
    Log(Fmt("[i] api-hash table: %zu hashes over %zu export names", g_apiHash.size(), g_apiNames.size()));

    // read the list before loading anything, so classification is ready during the loads
    std::ifstream cf(listFile);
    if (!cf.is_open()) Fatal("could not open " + listFile + " (looked in the current directory)");
    std::vector<std::wstring> toLoad;
    for (std::string line; std::getline(cf, line);) {
        if (line.size() >= 3 && (BYTE)line[0] == 0xEF && (BYTE)line[1] == 0xBB && (BYTE)line[2] == 0xBF) line.erase(0, 3);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        const std::wstring w = Widen(line);
        wchar_t full[MAX_PATH] = {};
        GetFullPathNameW(w.c_str(), MAX_PATH, full, nullptr);
        g_targetsFull.insert(LowerW(full));
        g_targetsName.insert(LowerW(FileNameW(w)));
        toLoad.push_back(w);
    }
    if (toLoad.empty()) Fatal(listFile + " has no entries");

    if (GetFileAttributesA(cfg::kSearchDir) != INVALID_FILE_ATTRIBUTES) SetDllDirectoryA(cfg::kSearchDir);
    else Log(std::string("[!] search dir not found: ") + cfg::kSearchDir);

    {
        const std::wstring exeName = FileNameW(g_hostPathLower);
        if (exeName != L"cs2.exe")
            Log("[i] host exe is " + Narrow(exeName) + " - loaders that key on the process name will stay dormant; "
                "rename to cs2.exe if nothing unpacks");
    }

    if (cfg::kHooks) InstallHooks();
    else Log("[i] hooks disabled (--nohooks): polling + DLL notifications only");
    if (p_LdrRegisterDllNotification && p_LdrRegisterDllNotification(0, &DllNotify, nullptr, &g_notifCookie) < 0)
        Log("[!] LdrRegisterDllNotification failed");

    g_hdrJournal = true;  // before anything can release a cached header
    std::thread hdrWatch(HeaderWatchLoop);
    std::thread monitor(MonitorLoop);
    std::thread keys(KeyLoop);  // started before the loads: a DllMain that never returns can't lock you out
    std::this_thread::sleep_for(std::chrono::milliseconds(100));  // baseline tick before loads

    std::vector<HMODULE> loaded;
    SetInternal(false);  // from here the main thread's activity (the loads, DllMain) is observed
    for (auto& w : toLoad) {
        HMODULE h = LoadLibraryExW(w.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        const DWORD err = GetLastError();
        SetInternal(true);
        if (h) {
            loaded.push_back(h);
            Log("[LOADED] " + Narrow(w) + " @ " + Hex(reinterpret_cast<uintptr_t>(h)));
        } else {
            Log(Fmt("[FAILED] %s (error %lu)", Narrow(w).c_str(), err));
        }
        SetInternal(false);
    }
    SetInternal(true);
    { std::lock_guard<std::mutex> lk(g_tidMx); g_internalTids.insert(GetCurrentThreadId()); }

    Log(Fmt("\n[i] %zu/%zu loaded, monitoring every %d ms (deep scan every %d ticks). dumps -> %s",
            loaded.size(), toLoad.size(), cfg::kIntervalMs, cfg::kDeepEvery, g_dumpDir));
    Log("[i] keys: d=dump pending  a=auto-dump  f=dump-on-free  s=deep scan now  t=list state  q/Enter=quit\n");

    keys.join();
    monitor.join();
    hdrWatch.join();

    if (g_notifCookie && p_LdrUnregisterDllNotification) p_LdrUnregisterDllNotification(g_notifCookie);
    g_hooksLive = false;
    if (g_logFile.is_open()) g_logFile.close();
    // Skip DLL_PROCESS_DETACH: game/target DLLs tearing down in a foreign host love to hang or crash.
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}
