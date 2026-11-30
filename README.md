# mapper / memwatch

An in-process loader and unpacker monitor for Windows x64. It loads a list of DLLs into its own
process and watches what they do to memory: manual mapping, header wiping, module unlinking,
code patching, decrypted payloads sitting in the heap, remote injection into other processes.
It reports what it sees and dumps suspicious regions to disk so they can be loaded into IDA or
another PE tool.

It is a sandbox host for one job: let a loader DLL run, catch the payload it unpacks or maps, and
grab it before it disappears.

Everything is in one file for now: [`src/memwatch.cpp`](src/memwatch.cpp) (~2.4k lines).

---

## Build

x64 only (there is a `static_assert`; the syscall-stub patching and PEB/LDR offsets assume x64).

```
MSVC : cl /std:c++17 /O2 /EHsc src\memwatch.cpp
MinGW: x86_64-w64-mingw32-g++ -std=c++17 -O2 src/memwatch.cpp -o memwatch.exe -lpsapi -static
```

**Don't build with `/guard:cf`.** The hook detours call trampolines that live in private
`VirtualAlloc` memory, and CFG would reject those indirect calls.

## Usage

1. Put a `dlls.txt` next to the exe, with one DLL path per line. `#` starts a comment, and a UTF-8
   BOM and trailing whitespace are handled.
2. Run `memwatch.exe [flags]`.

| flag | effect |
|---|---|
| `--nohooks` | don't patch ntdll; polling + DLL notifications only |
| `--verbose` | also log benign loads/unloads (system and game modules) |
| `--autodump` | write dumps immediately instead of queuing them |
| `--interval=<ms>` | scan tick, default 500, minimum 50 |
| `--list=<file>` | use another target list instead of `dlls.txt` |

Interactive keys:

| key | action |
|---|---|
| `d` | write all queued dumps |
| `a` | toggle auto-dump |
| `f` | toggle dump-on-free (on by default) |
| `s` | force a deep scan now |
| `t` | list tracked candidates / pending dumps |
| `h` / `?` | help |
| `q` / Enter | quit |

Output goes to the console and to `memwatch.log`. Dumps go to `.\dumps\` and are named
`<tag>_<base>_<size>_<hhmmss>_<ms>.bin`. Captured PE headers go to `.\dumps\headers\`. See
[Header journal](#header-journal).

### CS2-specific bits

These are hardcoded and are the first things to pull into config during the refactor:

- `cfg::kSearchDir` is CS2's `game\bin\win64`. It is passed to `SetDllDirectory`, so the target's
  dependencies (`tier0.dll` and so on) resolve. The Steam and game roots derived from it are used
  to classify modules as `game` rather than `OTHER`.
- If the host exe isn't named `cs2.exe`, it prints a hint. Some loaders check the process name and
  do nothing in the wrong host, so rename the exe if nothing unpacks.

---

## How it works

Three layers that cover for each other's blind spots:

```
 target DLL(s) ──LoadLibraryExW──▶ [ host process: memwatch.exe ]
                                     │
   event layer ─ ntdll stub hooks + LdrDllNotification ──▶ lock-free ring ──┐
   scan layer  ─ VAD walk + PEB walk + thread/stack scan every tick ───────┼─▶ monitor thread ─▶ log / dumps
   dump layer  ─ on demand, on score, or right before free/unmap ──────────┘
   hdr journal ─ 1 ms watcher + hook/scan captures ─▶ dumps\headers\*.bin + index.csv
```

### Startup sequence (`main`)

1. Parse args. Allocate a TLS index, which must be < 64 so it fits in `TEB->TlsSlots`.
2. Open the log and create `dumps\`. Resolve ntdll exports and the Windows directory.
   Build a `\Device\HarddiskVolumeN → C:` map so VAD-mapped file names can be compared with
   LDR paths.
3. Allocate a 1 MB **scratch buffer** with `VirtualAlloc` and mark it as "own". All big reads
   on the monitor thread go through it, never the heap or the stack. The point is that the tool
   doesn't leave copies of PE headers lying around for its own raw-PE scanner to find.
4. Seed the module table with what is already loaded (exe + Windows = "plumbing"). Record the
   `LoadLibrary*` / `LdrLoadDll` addresses, which are used to flag `CreateRemoteThread(LoadLibrary)`-style
   thread starts.
5. Build the **API-hash table** (see below).
6. Read `dlls.txt` before loading anything, so classification is ready while the loads happen.
7. Install the hooks and register the DLL notification.
8. Start the monitor and key threads **before** the loads. A `DllMain` that never returns can't
   lock you out, and you can still dump and quit.
9. Turn off the "internal" flag on the main thread and `LoadLibraryExW` each target. From that
   point the main thread's activity, including the targets' `DllMain`s, is observed.
10. On quit, unregister, then `TerminateProcess` itself. This skips `DLL_PROCESS_DETACH` on
    purpose, because game DLLs torn down in a foreign host tend to hang or crash.

### Event layer: ntdll syscall-stub hooks

Seven `Nt*` stubs are hooked:
`NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtFreeVirtualMemory`,
`NtMapViewOfSection`, `NtUnmapViewOfSection`, `NtCreateThreadEx`, `NtWriteVirtualMemory`.

**Patch technique.** A stock x64 stub looks like this:

```
4C 8B D1                 mov r10, rcx
B8 xx xx xx xx           mov eax, SSN
F6 04 25 08 03 FE 7F 01  test byte [7FFE0308h], 1    ; SharedUserData syscall-mode check
75 03                    jne +3
0F 05 C3                 syscall ; ret               (+0x12)
CD 2E C3                 int 2Eh ; ret               (+0x15)
```

- `StubLooksClean` checks for exactly that byte pattern. If an AV/EDR has already hooked a stub,
  that hook is skipped and not stacked.
- The first 12 bytes are overwritten with `mov rax, imm64 ; jmp rax` to the detour.
- The trampoline (the "original") rebuilds `mov r10,rcx / mov eax,SSN / test` and then jumps back
  into ntdll's own `syscall` or `int 2Eh` instruction. Nothing needs relocating, and the syscall
  still executes from inside ntdll, so it looks normal to anything that checks the call site.
  This is an indirect-syscall trampoline.

**Re-entrancy guard.** The detours run inside the memory allocator, so they can't use `malloc`,
locks the hooked code might hold, or C++ `thread_local`. MinGW implements `thread_local` through
emutls, which calls `malloc`. Instead, a per-thread word is read straight from
`TEB+0x1480 (TlsSlots)[idx]`:

- the low 16 bits count recursion depth (`HookScope` increments and decrements it);
- bit 16 is the "internal" flag, set on the tool's own threads.

A hook only records an event when depth is 0, the thread isn't internal, and hooks are live.

**What each detour does.** The real syscall runs first, and on success the detour does the following:

| hook | records when | side effects |
|---|---|---|
| Alloc | exec protection (self) / any (remote) | tracks the allocation, caches its header |
| Protect | private/mapped: anything to/from exec. Image: only RWX (the loader flips RW↔RX all the time) | tracks it if it became exec |
| MapView | self: non-image view with exec protection. Remote: always | tracks it, caches the header |
| CreateThreadEx | always | start address region kind |
| WriteVirtualMemory | remote only | – |
| Free / Unmap | runs **before** the real call, only for tracked exec regions | **dump-on-free**: writes the region to disk, restoring the cached header if it was wiped, then untracks it |

Every event gets an **origin** from `FindOrigin`, which walks raw stack qwords upward (up to
0x3000 bytes) and takes the first value that

- is not inside a "plumbing" module (Windows or the exe),
- is preceded by a `call` (`E8 rel32` or `FF /2` with ModRM length decoding), so it looks like a
  real return address.

It uses no unwinder, so it never touches the loader lock. Origin kinds: host/windows, a known
module, a tracked unbacked allocation, untracked unbacked memory, or an image that no loader list
contains. Anything unbacked or unlisted makes the event a `[SUSPECT ev]`.

**DLL notifications** (`LdrRegisterDllNotification`) run under the loader lock, so they only record
the event. They update the module range table, cache the new image's header (for later wipe
detection), and attribute the load to a caller.

**Lock-free plumbing the hooks rely on:**

- `g_mods`: a sorted module range array behind a **seqlock**. Writers use an SRW lock plus an
  odd/even sequence; readers retry on a torn read. It is used for origin lookups.
- `g_track`: fixed array (1024 slots) of tracked exec allocations, claimed with CAS. A freed slot
  goes back to base 0 and is reused.
- `g_hdr`: 256 × 4 KB header cache, holding a copy of each PE header taken as early as possible.
  It is used to detect wiped headers and to restore them in dumps.
- `g_ring`: a 4096-slot **MPSC ring** of POD `EventData`. Each slot has its own sequence number.
  On overflow it overwrites the oldest entries and counts them as dropped, and the consumer detects
  slots that have been lapped.
- Dumping from inside a hook uses a static 1 MB buffer under an SRW lock and allocates nothing.

### Scan layer (monitor thread)

The monitor drains the event ring every 25 ms and runs a scan tick every `--interval` ms. Every
6th tick is a **deep** tick, and `s` forces one.

Each tick:

1. **`WalkLdr`** reads all three PEB loader lists (load / memory / init order) with
   `ReadProcessMemory` on itself, so a concurrent unlink can't crash it. For each module it records
   which of the lists it is in, plus its base, entry, SizeOfImage, full and base name.
2. **`WalkVad`** runs `VirtualQuery` over the whole address space and groups regions by
   `AllocationBase`. Per allocation it records span, committed / exec / RWX bytes, the region
   list, a layout hash, and `imageLike` (committed exec *and* non-exec regions with ≥2 distinct
   protections, i.e. the shape a manually mapped PE leaves).
3. **Candidates** are every non-image allocation with exec bytes that isn't the tool's own.
   Images that no loader list contains are added to the "hot" ranges as well.
4. **`ScanThreads`** goes over every thread in the process except the tool's own. If a thread's
   Win32 start address falls inside a hot range it counts as a **thread_start** hit. Then up to
   512 KB of its stack is scanned for qwords that point into a hot range *and* look like
   return addresses, which count as **stack_retaddr** hits.

#### Scoring unbacked exec memory (`ScoreCandidates`)

| signal | points |
|---|---|
| PE header at the allocation base | 50 |
| header seen or cached earlier, now gone (**wiped**) | 40 |
| a thread starts in it | 40 |
| threads have return addresses into it | 30 |
| ≥32 pointers into loaded modules (an IAT someone resolved) | 30 (≥8 → 15) |
| image-like protection layout | 20 |
| first page all zero (no header) | 15 |
| exec view of a mapped section | 15 |
| RWX bytes present | 10 |
| content hash changed between ticks | 10 |
| *deep:* `RtlLookupFunctionEntry` hits (someone called `RtlAddFunctionTable` for it) | 25 |
| *deep:* ≥4 distinct API-name hashes found, ≥2 of them "interesting" | 25 |
| *deep:* entropy of the first exec region > 7.2 | 5 |

It reports at a score of 50 if the score holds for 2 ticks, or immediately at 80. It reports again
if the score climbs another 20 or more. Reported regions are queued for dumping as `mapped_pe`,
`wiped_pe` or `suspect_exec`. Changes in size or layout and disappearances are logged as well.

**API hashes.** At startup every named export of ntdll, kernel32 and kernelbase is hashed with
**ror13** (the Metasploit/Cobalt Strike shellcode convention), **djb2** and **fnv1a**. Hashes with
2 or more zero bytes, and 0xFFFFFFFF, are dropped as too common. A 64K-bit Bloom filter sits in
front of the hash map. A deep scan slides a 4-byte window over exec memory (up to 4 MB) and
reports which APIs show up. The ones that matter are `LoadLibrary*`, `GetProcAddress`,
`VirtualAlloc/Protect`, `NtCreateThreadEx`, `NtMapViewOfSection`, `LdrLoadDll`,
`RtlAddFunctionTable` and similar.

#### Image checks (`CheckImages`)

Every `MEM_IMAGE` allocation is cross-checked against the PEB:

- **In no loader list** for 3 ticks (ignoring resource-only images and `.mui`) points to a manual
  `SEC_IMAGE` map or a fully unlinked module, so it is dumped as `unlisted_image`.
- **Missing from the load or memory order list** means it was partially unlinked. Missing only from
  init order is just noted, because a `DllMain` that never returns also leaves a module out of it.
- **PE header gone** means it was wiped after load, so it is dumped as `hdrwiped_*`. The dump gets
  the cached header back.
- **SizeOfImage mismatch** between header, LDR and VAD.
- **LDR EntryPoint** outside the image or different from the header's entry.
- **LDR path ≠ the file the VAD actually maps** (comparing the file name decides between suspect
  and just odd), or **no backing file** at all, which means deleted, transacted (doppelgänging) or
  phantom.
- **Protection layout change** on an image after it has settled.

#### Integrity vs disk (`IntegrityPass`, deep ticks)

For every loaded module except the exe, the module's file is read from disk (≤512 MB) and
**relocated to the live base** with the file's own `.reloc`. Then every exec section is compared
byte for byte with memory. The IAT range and this tool's own 12-byte stub patches are masked out.

- Differences are grouped into runs (gaps ≤16 bytes are merged).
- Fewer than 32 differing bytes only counts if a run sits within 16 bytes of an export start
  *and* decodes as a jump: `E9 rel32`, `FF 25 [rip]`, `mov rax,imm64; jmp rax`,
  `push imm32; ret`, or `int3`. That is the signature of an inline hook.
- It prints up to 8 runs with their bytes, the nearest export and the decoded jump target.
- If more than 50% of a section differs, the section was self-decrypted, packed or stomped, and the
  module is dumped as `modified_*`.
- After the first diff, each section's hash is stored. Later deep ticks re-diff only when a hash
  changes.

#### Raw PE buffers (`RawPeScan`, deep ticks)

It looks for decrypted payloads waiting to be mapped. It scans on a 16-byte stride for an `MZ`
header that passes a **strict** parse (sane machine, alignment, SizeOfImage and section RVAs) in:

- private non-exec memory (heap, `VirtualAlloc` RW),
- pagefile-backed writable shared views,
- the body of a target DLL's own image (embedded payload), skipping its own header.

The total budget is 512 MB per pass, with regions over 256 MB skipped. It decides between
**file layout** and **mapped layout** by checking whether `PointerToRawData == VirtualAddress` and
dumps the matching extent (`raw_pe_file` / `raw_pe_mapped`), noting when the region end cuts it short.

Also, every tick, it logs private-bytes jumps of 16 MB or more.

### Dump layer

- **Queued by default.** A finding goes into a pending list, and `d` writes it. `a` or `--autodump`
  writes immediately instead. Each base is dumped once unless a finding escalates.
- **Dump-on-free** runs inside the Free/Unmap hooks. A tracked exec region is dumped right before the
  loader releases it, which catches payloads that only live for a moment.
- **Unreadable pages are zero-filled**, so offsets stay correct.
- **Header restore.** If the live header is gone and a cached copy exists, the cached copy is put
  back at offset 0.
- **Realign.** For image-layout dumps, the section table is rewritten so
  `PointerToRawData = VirtualAddress`, `SizeOfRawData` = aligned virtual size (clamped to the dump),
  `FileAlignment = SectionAlignment` and `ImageBase` = where it actually lived. IDA and other PE
  parsers then load the dump directly, with no rebasing or unmapping step.
- Dumps are capped at 1 GB.

### Header journal

A manual mapper usually wipes the PE header right after mapping, often from inside the image's own
`DllMain`. Once it's gone, rebuilding a dump means guessing ImageBase, SizeOfImage, the section
table and the data directories. The journal gets the header **before** that happens and writes it to
disk immediately, so it survives the wipe, the free, and the process.

**Capture points.** Every one of these goes into the header cache. The hook-side ones are alloc-free
and use `PeSane`, not `ParsePe` and its `std::vector`.

| source tag | when |
|---|---|
| `thread-hook` | `NtCreateThreadEx` with a start outside any known module, captured **before** the syscall, because once the thread runs, the entry point can wipe the header |
| `origin` | any hooked syscall or DLL load whose origin is unbacked or unlisted memory. That is usually the mapped image's `DllMain` / CRT init, or the mapper stub, and the wipe tends to come next. A manual-mapped image loading its own imports triggers this |
| `protect-hook` | **any** protection change on tracked non-image memory, including non-exec ones. Mappers set per-section protections after laying out the image, and the header page is often made writable just before it's zeroed |
| `alloc-hook` / `mapview-hook` | exec allocation / exec data view (rarely has a header yet; the watcher picks it up) |
| `watcher` | the **header-watch thread** polls the first page of every tracked exec allocation every 1 ms (high-resolution waitable timer, Win10 1803+; ~15 ms without it) |
| `scan` | PE header at the base of an unbacked exec allocation on a scan tick |
| `embedded` | PE header on a **page boundary inside** an exec allocation (image placed after a stub), checked during the scan tick's content pass. Also scored (+40), logged as `[PE HDR]` and queued as an `embedded_pe` dump |
| `unlisted-image` | `SEC_IMAGE` view in no loader list |

Headers of normal `LoadLibrary` loads (`dll-notify`) are cached for wipe detection but not
journaled, since the file on disk already has them.

**Revisions.** The watcher keeps polling a header after capturing it. Every distinct version gets
journaled as its own revision (`r1`, `r2`, …, up to 8 per base). This covers a header caught halfway
through a `memcpy`, and mappers that patch fields before wiping. The copy used to **restore dumps**
stays the first one unless that copy fails a strict parse and the newer one passes (caught
mid-write). A mapper zeroing `SizeOfImage` doesn't get to corrupt the restore copy.
When the header disappears, the watcher logs `[HDR] PE header at … wiped/overwritten`.

**Output** in `dumps\headers\`:

- `hdr_<base>_<SizeOfImage>_r<rev>_<hhmmss>_<ms>.bin`: the raw 0x1000 header page, exactly as it
  was in memory.
- `index.csv`: one row per captured header revision:

| column | content |
|---|---|
| `time`, `source`, `note`, `rev` | when, which capture point, `first capture` / `header changed` / `inferred`, revision |
| `base`, `region`, `alloc_base`, `vad_span` | where the image actually lives, private/mapped/image/freed, its allocation, and the VAD size |
| `image_base`, `size_of_image`, `rebase_delta` | ImageBase and SizeOfImage **from the header**, and `base − image_base` |
| `size_of_headers`, `entry_rva`, `entry_va` | |
| `machine`, `characteristics`, `dll_characteristics`, `subsystem`, `timestamp`, `file_align`, `section_align` | |
| `export` … `iat` | data directories as `rva:size` (export, import, reloc, exception, tls, iat) |
| `sections` | `name@va+vsize/raw:ptr+size/characteristics;…` |
| `header_file` | path of the saved `.bin` |

**No header at all.** If an unbacked exec allocation reaches `[SUSPECT EXEC]` and no header was
ever seen at its base or inside it, an `inferred` row is written with `image_base = base` and
`size_of_image = vad_span`. Those are the values you'd use to rebuild the dump.

**Rebuilding a wiped dump:**
1. Find the dump's base in `index.csv` and take the `.bin` of the last revision before the wipe
   (normally `r1`).
2. Write it over offset 0 of the dump.
3. Set `ImageBase` to the actual `base`, because the mapper already applied relocations for that address.
   The dump-time realign (`PointerToRawData = VirtualAddress`) still applies if the dump came from
   memwatch.

Dumps memwatch writes itself already restore the cached header automatically. The journal is for
everything else: dumps taken by other tools, regions freed before a dump, or a cache entry that was
lost.

**Slot lifecycle.** A cached header slot is never modified once published: a new revision goes into
a new slot. When a region is freed, its slot is marked *released* (`base|1`). It's then invisible
to `CachedHeader` but is kept until the watcher has journaled it. Only the watcher returns slots to
empty, so the data behind a published slot is always stable. Every 250 ms a sweep releases slots
whose memory is gone without a free being seen (direct syscalls, `--nohooks`).

### Avoiding self-detection

A memory scanner inside the process it scans has to keep its own activity out of the results:

- **Own allocations** (scratch buffer, trampoline page, `OwnBuf`s, the tool's thread stacks) are in
  `g_own` and are skipped by the scanners.
- **Header journal files** are written with `WriteFile` straight from the header slot, never via a
  heap buffer.
- **Internal threads** (main after the loads, monitor, keys, header watcher) are skipped by the thread scan and set
  the internal TLS bit, so the hooks ignore them.
- **No PE bytes in the heap.** File reads for the disk diff use `OwnBuf` (`VirtualAlloc`), and the
  header copies in the raw scanner live on the monitor stack, which is registered as its own.
  A stale `MZ` in the heap would otherwise get reported as a decrypted payload.
- **No loader lock on the monitor.** Name lookups use the last `WalkLdr` snapshot, not
  `GetModuleFileName`, so a target stuck in `DllMain` can't freeze the monitor.
- Hooked stubs are masked out of the ntdll integrity diff.

---

## Log tags

| tag | meaning |
|---|---|
| `[ev]` / `[SUSPECT ev]` | hook event; suspect if the origin is unbacked/unlisted, or it's exec/remote |
| `[load]` / `[SUSPECT LOAD]` | DLL load; suspect if it comes from outside system/game/target paths |
| `[+]` / `[-]` / `[~]` | exec candidate first seen / gone / changed |
| `[SUSPECT EXEC]` | unbacked exec allocation crossed the score threshold |
| `[WIPE]` | a PE header seen earlier has been erased |
| `[SUSPECT IMAGE]` | image vs loader list inconsistency |
| `[SUSPECT PATCH]` | exec section differs from disk |
| `[RAW PE]` | PE buffer found in non-exec memory |
| `[PE HDR]` | PE header embedded inside an exec allocation (not at its base) |
| `[HDR]` | header journaled / inferred / wiped after capture |
| `[DUMP]` | a dump was written |
| `[mem]` | big private-bytes jump |
| `[i]` / `[!]` / `[FATAL]` | info / warning / fatal |

---

## Limitations / known blind spots

Worth knowing before trusting a clean run:

- **Direct syscalls bypass the event layer.** A loader with its own `syscall` instruction never
  goes through the hooked stubs. The scan layer still sees the *result* (VAD, PEB, threads), but
  without origin attribution and without dump-on-free.
- **Not hooked:** `NtAllocateVirtualMemoryEx`, `NtMapViewOfSectionEx`, `NtCreateThread`,
  `NtQueueApcThread(Ex)`, `NtSetContextThread`, `NtCreateSection`. APC injection and thread
  hijacking only show up through the thread and stack scan.
- **The hooks are detectable.** The 12-byte patch on each stub is visible to any loader that
  checks ntdll integrity, and an anti-analysis loader may stay dormant. `--nohooks` is there for
  that case.
- **Hook installation isn't atomic.** The 12-byte write is plain `memcpy`. If a Windows
  thread-pool or loader worker thread executes a stub during the write, it can run a half-patched
  stub. This only happens once, at startup, so the window is small, but it exists.
- **Dump-on-free does file I/O inside `NtFreeVirtualMemory`** on the caller's thread. That's fine
  for the exec regions it tracks, but it is heavy work to do inside an allocator path.
- **Polling granularity.** Something that maps, runs and wipes itself between two ticks is only
  caught by the hooks.
- **Header capture is still a race.** The watcher only polls allocations that are already
  *tracked* (seen by a hook or a scan tick), at 1 ms. A header that is written and wiped within
  that window, with no hooked syscall in between, is missed. Under `--nohooks`, tracking only
  starts at a scan tick, so short-lived headers are mostly lost. Embedded (non-base) headers are
  only checked on scan ticks, not polled.
- **Fully wiped headers aren't reconstructed.** If the DOS header is wiped but the NT headers are
  left intact, that counts as wiped. Searching for a stray `PE\0\0` and rebuilding is possible
  but not done.
- **Fixed-size tables.** 2048 modules, 1024 tracked regions, 256 cached headers and 4096 ring
  slots. Overflow drops events (logged) or skips tracking (not logged).
- **The process is the sandbox.** The targets run with full rights inside this process. Use a VM
  for anything untrusted.
