# ARCHITECTURE — uml-nt: quyết định kiến trúc (HANDOFF §10)

Quyết định kiến trúc lớn ghi ở đây, đánh số D. Các quyết định D1–D10
nằm trong research notes (repo nghiên cứu); file này bắt đầu lại từ
D11 trong tree chính.

## D11 — Trang guest PHẢI đến từ kernel page allocator (2026-09-29)

**Quyết định:** mọi trang guest (run 64K cho per-VMA views, COW copies,
sau này ELF loader) cấp qua `alloc_pages(GFP_KERNEL, order)` — kernel
buddy allocator — KHÔNG BAO GIỜ qua allocator riêng tự quản vùng
section. physalloc chỉ là lớp refcount trên buddy
(skas/physbackend.c = backend; unref về 0 = `__free_pages`).

**Bối cảnh (root cause M3.3):** allocator riêng `probe_phys` cấp 64K-runs
từ image_end trở đi, trong khi buddy/slab của kernel quản lý CÙNG vùng
đó (`arch_mm_preinit` chỉ đặt `min_low_pfn = PFN_UP(__pa(uml_reserved))`
— loại image, không biết runs của ta). Hai allocator cùng trao một trang:
guest viết vào run (guard write, mm_clone eager copy, child text
self-write) đập SLUB metadata/maple node → freelist rác → kernel chết
SAU probe: `kmem_cache_alloc` deref NULL-cache và
`mtree_load(&sparse_irqs)` node rác `0xffffff00` từ `deliver_alarm`
(sigqueue alloc — timer là thread cấp phát bận rộn nhất). Điểm rơi KHÔNG
xác định (mỗi run một chỗ khác nhau) — đặc trưng corruption.

**Hệ quả thiết kế:**
- Offset run = `page_to_pfn(pg) << PAGE_SHIFT` — ĐỘNG. Không code nào
  được giả định layout cố định trên image (không burn runs, không
  `alloc_at(offset cố định)`, không guard-VA tính theo delta từ entry).
- VMA 1 run: đơn giản (single-run luôn contiguous). VMA ĐA run cần
  cấp PHÂN ĐOẠN contiguous từ buddy (một `MapViewOfFileEx` phủ cả
  VMA) — chốt ở D12.
- Ràng buộc NT giữ nguyên (mm_clone): VMA giữ rsp phải eager-copy lúc
  fork — VEH dispatch đẩy exception frame lên stack bị fault, trang
  COW-RO giết dispatch trước khi handler chạy.
- Giả định identity `va == RAM_BASE + run_off` chỉ đúng cho run CHƯA
  bị COW-copy; syscall translate (write/…, M3.7) phải đi qua VMA tree
  (`va → vma → run_off + (va - start)`), không trừ thẳng ram_base.

## D12 — Span đa-run = block buddy order cao; block chỉ free khi MỌI run refs=0 (2026-09-29)

**Quyết định:** VMA đa-run (segment ELF, stack — M3.4 loader) lấy
contiguity từ chính buddy: `uml_nt_phys_alloc_span(ph, nruns)` →
`alloc_pages(GFP_KERNEL|__GFP_ZERO, RUN_ORDER + ceil_log2(nruns))` —
block buddy cấp nguyên khối là contiguous by construction. Không
thêm allocator, không drán runs rải rác rồi hy vọng kề nhau. Refcount
vẫn tính per-run (mm context claim từng run); block backend chỉ được
`__free_pages` khi **mọi** run của block đều refs=0 (scan block từ
owner run — `span_len`/`span_back` per run).

**Vì sao free-theo-block:** COW split tách VMA theo run — các piece
flank vẫn tham chiếu run cũ của block. Free ngay khi owner run
refs=0 (logic cũ) = rút backing sống dưới chân piece flank →
use-after-free (chạm được thật: parent drop sớm hơn child sau khi
child đã copy-out một run). Scan-all-runs trước khi free là điều kiện
đúng duy nhất.

**Hệ quả:**
- Over-allocation được chấp nhận (block 2^k ≥ nruns; padding run nằm
  trong block, buddy không rehand — refcount layer không track
  padding).
- VMA mới sau loader: `uml_nt_elf_load` tạo một VMA per vùng load
  (segments cùng run bị MERGE: union flag bits → `prot_from_flags` —
  OR trực tiếp PAGE_* không hợp lệ, NT PAGE_* không phải lattice).
- ET_DYN chọn base first-fit trên các VMA có sẵn từ RAM_BASE (PIE
  analogue) — hỏi mm, không đoán vị trí.
- Stack guest do loader đặt: 1 run ngay trên region cao nhất
  (`uml_nt_elf_stack_place`) — stack thuộc về image đang nạp, không
  đụng vùng có sẵn.
- Nguồn ảnh guest (M3.4): launcher path — `uml_nt_exec=<file>` trên
  cmdline, launcher đọc file nạp vào section, đưa handle qua
  boot-info v2 (`exec_section`/`exec_size`, append-only). Kernel map
  view read-only ở VA cố định 0x0C000000 (dưới block stub_data
  0x10000000 — cùng lý do cố định-VA như stub bootstrap), parse,
  copy vào runs, unmap. Rootfs thật (M3.5 ubd) sẽ thay nguồn này.
- Guard-VA cho probe truyền qua r12/r13 (callee-saved, init_regs) —
  hết slot-patch theo offset tuyệt đối trong blob (D11: không có VA
  cố định nào để patch cả).

## D13 — ubd đồng bộ, không io thread; fd table NT cho host files (2026-09-29)

**ubd trên os-Windows chạy đồng bộ, không io thread.** Upstream 6.18
ubd chạy mọi I/O qua helper thread + pipe (`start_io_thread` → os_pipe
+ poll). NT backend không có pipe poll-able (`os_pipe` PANIC), và
overlapped I/O là bài toán M4 — nên `os-Windows/ubd_user.c` trả
`-ENOSYS` từ `start_io_thread`; upstream `ubd_driver_init` tiếp nhận
gracefully ("falling back to synchronous I/O") nhưng 6.18 submit path
LUÔN ghi request vào thread_fd — với thread_fd=-1 request bị retry mãi
(BLK_STS_DEV_RESOURCE → mount treo). Patch 0012 thêm nhánh
`thread_fd < 0` chạy `do_io()` ngay trong queue_rq +
`blk_mq_end_request` (chấp nhận được: vCPU đang chờ request này, timer
alarm là NT thread riêng vẫn tick). Patch 0013 bỏ `:` khỏi separator
của ubd cmdline — "Z:\..." bị upstream tách nhầm thành COW layer (kẻ
địch là dấu hai chấm của drive DOS).

**os_file cho host files = fd table NT nhỏ (16 slot), I/O đồng bộ
explicit-offset.** `os_open_file` → NtCreateFile
(FILE_SYNCHRONOUS_IO_NONALERT), fd = index vào table {handle, pos};
pread/pwrite truyền LARGE_INTEGER offset thẳng vào
NtReadFile/NtWriteFile; stream read/write giữ pos trong table
(os_seek_file = ghi bookkeeping). Giá trị POC, ghi rõ trong file.c:
`os_sync_file` = no-op (crash có thể mất đuôi write), `os_lock_file` =
no-op (single-instance), falloc_punch/zeroes trả `-EOPNOTSUPP` —
upstream tự `blk_queue_disable_discard` qua map_error (degrade đúng
đường có sẵn, không fork code).

**COW: khai unsupported.** `CONFIG_BLK_DEV_COW_COMMON` default =y theo
UBD, nhưng cow_user.c upstream là libc-host code (unistd/arpa/inet) —
không thể build dưới D1. Năm symbol COW được stub trong
`os-Windows/ubd_user.c`: `read_cow_header` trả `-EINVAL` (đúng
semantics "plain file" upstream), phần còn lại stub_panic (không
reachable).

**drivers/ build chọn lọc.** Patch 0004 cho `drivers/` vào build lại
dưới OS_WINDOWS; patch 0011 viết lại drivers/Makefile: nhánh
OS_WINDOWS chỉ build `ubd.o = ubd_kern.o` (user side từ os-Windows/),
nhánh còn lại giữ nguyên upstream. Lưu ý: CONFIG_MCONSOLE và
CONFIG_STDERR_CONSOLE mặc định =y — phải tắt MCONSOLE trong defconfig
(mconsole_kern.h có sẵn no-op cho !CONFIG_MCONSOLE) và nhánh
OS_WINDOWS không được phép leak các obj-$ đó.

**Gate M3.5** (không cần console/tty): rootfs.ext4 8MB chứa
/sbin/init static freestanding (viết syscall thẳng, exit 42), build
bằng `mke2fs -d` (không cần root/loop). Boot grep hợp đồng:
`EXT4-fs (ubda): mounted filesystem` + `VFS: Mounted root (ext4
filesystem)` + `Run /sbin/init as init process`; boot sau đó park
trong stub_panic start_userspace (việc M3.7/M3.8) → timeout 124 =
"đã tới cuối đường". devtmpfs mount báo `error mounting -2` — ghi
nhận, xử lý cùng M3.8 (busybox cần /dev).

## D14 — Console TTY = tty_driver thật + seam stdio handles, không port chan/line (2026-09-29)

**Console M3.6 là driver thật nhưng không port stack chan/line của
upstream.** Upstream 6.18: stdio_console + line + chan (~1900 dòng)
— phần generic (tty core, line discipline, flip buffers) KERNEL đã
có sẵn (CONFIG_TTY=y); phần riêng của UML (chan layer) là fd/poll
shaped — thứ NT backend không có (os_pipe PANIC, overlapped là M4).
Port chọn lọc trong `os-Windows/console.c`:
- **1 tty_driver (major 4, /dev/tty0) trên 1 tty_port**: ops
  open/close = `tty_port_open`/`tty_port_close` (generic, đòi
  port->ops khác NULL — dùng `struct tty_port_operations{}` rỗng),
  write → đường ghi console. `tty_alloc_driver(REAL_RAW|DYNAMIC_DEV)`
  + `tty_register_device(driver,0,NULL)` — đúng recipe
  `register_lines` của line.c.
- **1 struct console** (name "tty", index 0, CON_PRINTBUFFER|CON_ANYTIME)
  — printk route qua đây (`printk: legacy console [tty0] enabled`
  trong log = hợp đồng); kernel tự thêm `console=tty0` vào cmdline
  (um_arch DEFAULT_COMMAND_LINE_CONSOLE).
- **Input = thread đọc stdin**: `boot-info v3` thêm `stdio_in`
  (append-only; launcher GetStdHandle(STD_INPUT_HANDLE)); reader
  thread block trong NtReadFile → `tty_insert_flip_string` +
  `tty_flip_buffer_push` — pattern `deliver_alarm()` (host thread
  gọi thẳng vào kernel context, không cần irq/epoll). EOF/stdin hỏng
  → thread park sau 1 dòng log (loud, không silent). Raw console
  input handle (interactive thật) là việc M4 — CI pipe stdin là FILE
  handle nên NtReadFile chạy sạch.
- **Pitfall §4.1 #13** (ghi console race): mọi write ch funnel qua
  `nt_console_write()` (util.c) với spinlock `__sync` CAS (lock
  cmpxchg cả ELF lẫn PE — không cần SRWLock trong D9 table).

Chữ ký tty_operations 6.18 (lỗi compile gặp phải): `.write = ssize_t
(tty, const u8 *, size_t)`, `.write_room = unsigned int (tty)`.

## D15 — uaccess OS_WINDOWS = walker qua VMA tree, không phải page-table (2026-09-29)

**M3.7.** Upstream `arch/um/kernel/skas/uaccess.c` dựng uaccess trên
page table của `current->mm`: trên UML, guest VA space CHÍNH là địa
chỉ kernel (guest page = trang kernel; `virt_to_pte` + `page_address`
+ memcpy). Trên NT mô hình đó không tồn tại: guest address space sống
trong stub process (per-VMA views của section — D10/M3), kernel chỉ
biết nó qua `uml_nt_mm` của conn. Vì vậy dưới `CONFIG_OS_WINDOWS`:

- Patch **0014** bỏ `uaccess.o` upstream khỏi `arch/um/kernel/skas/`
  (giữ cho OS_LINUX); `os-Windows/skas/uaccess.c` cung cấp cùng
  contract: `raw_copy_from_user/to_user`, `strncpy_from_user`,
  `strnlen_user`, `__clear_user` + 2 futex atomic.
- Phần walker là file PURE `uaccess_walk.c` (unit test Linux CI):
  dịch guest VA từng chunk 4K (chunk không bao giờ vường VMA biên —
  VMA là bội run 64K), memcpy/strnlen qua flat view
  `uml_boot.physmem_base + off`. All-or-nothing (-1 khi có byte
  không map được); convention retval theo upstream (raw_copy_* trả
  số byte CHƯA copy; strnlen_user trả 0 = fault).
- **Nguồn mm**: dispatch (D16) cài `uml_nt_uacc_set_mm(conn->mm)`
  cho ĐÚNG MỘT lượt chạy handler rồi trả NULL — ngoài handler mọi
  uaccess fault (fail-safe, không bao giờ deref mù qua flat view).
  VFS syscall thật của guest sẽ dùng cùng seam khi có task context
  (M3.8).
- Futex atomic = translate 4 byte + `__sync` trên flat view — đúng
  cho trang private; futex trên trang COW-shared sẽ ghi Shared page
  không fault (threads là M5, ghép cùng M4 signals).
- `__access_ok` giữ generic (guest VA < TASK_SIZE là đủ — translate
  mới là phán quyết cuối).

## D16 — Syscall surface = dispatch riêng trong os-Windows/skas/syscall.c (2026-09-29)

**M3.7.** Bề mặt syscall guest phục vụ theo conn (1 conn = 1 guest
process), shape giống `handle_syscall` upstream: `d->regs.rax` = nr,
`d->args[6]` = ABI (rdi rsi rdx r10 r8 r9), retval về `d->retval`.
Điểm dời Reality NT:

- **Ops kèm syscall**: mmap/munmap/mprotect trả kết quả bằng cách
  STREAM stub ops qua cơ chế plan sẵn có (stub tự thao tác address
  space của chính nó — đúng mô hình seccomp-stub upstream); retval
  syscall được PARK trong `conn->plan_retval` vì `d->retval` đang
  là kênh vận chuyển kết quả từng op (do_action ghi 1/0) — plan
  rỗng mới republish retval trước NONE cuối. Đây là lý do
  `plan_has_retval` tồn tại (INIT/FAULT đặt 0).
- **Thứ tự theo busybox /init**: exit/exit_group (halt), getpid/
  gettid/getppid/get*id, set_tid_address, rt_sigprocmask/rt_sigaction
  (no-op POC), brk (heap run đặt trước trong mm — buddy không nợ
  kề nhau nên heap KHÔNG vượt reservation; hết chỗ = ENOMEM), mmap
  anon|private (+MAP_FIXED trên vùng FREE; file-backed = ENOSYS),
  mprotect (1 VMA, không COW), munmap (trọn VMA — UnmapViewOfFile
  là whole-view), write (fd 0/1/2 = console), read (ENOSYS tới
  M3.8), ioctl → ENOTTY (non-interactive), wait4 (reap con ĐÃ
  chết; con sống → -EAGAIN — block thật cần scheduler M3.8),
  fork/clone(!CLONE_VM) → hook `uml_nt_sys_fork` (cỗ máy M3.3).
- **Mặc định = -ENOSYS + os_info loud** — chính là "mỗi boot fail
  chỉ syscall thiếu kế tiếp": log nêu nr để thêm handler tiếp.
- **KHÔNG mô phỏng openat/fstat/getdents64/execve** ở tầng này:
  bytes nằm trong ext4 trên ubda, chỉ VFS của guest đọc được —
  cần kernel task thật chạy userspace() loop (M3.8); mô phỏng
  tắt đường VFS = phá khoá kiến trúc M3.5.

## D17 — Guest exec qua binfmt_umlnt riêng (2026-09-29, Shelley duyệt chốt)

**Quyết định:** thêm binfmt handler riêng `binfmt_umlnt` (hướng a) cho execve
guest — KHÔNG patch binfmt_elf ép align 64K (hướng b, loại).

**Lý do:**
- binfmt_elf upstream giả định ptes/guest-VA = kernel-VA — không tồn tại trên
  backend này. Patch nó = mượn code nhưng đánh cắp semantics, churn rebase lớn.
- Module song song đúng triết lý D-series (os-Windows song song os-Linux,
  không fork core): backing guest VA = section views (D10/D11), uaccess đi
  VMA tree (D15), không ptes.
- Loader kernel-side M3.4 (skas/elf.c) tái sử dụng làm phần nạp của handler.

**Hệ quả (đã chốt trong audit M3.8):**
- `mm_id` thêm `void *nt_conn` (patch 0015, #ifdef OS_WINDOWS) — conn chứa
  state D10 (events/proc/mm/plan); init_new_context/destroy_context →
  uml_nt_mmctx_init/destroy (spawn/kill stub thật, bỏ park).
- userspace() per-task: interrupt_end → sync plan → set regs → wait evt_in
  (turnstile per-conn) → serve (syscall qua D16 handle_syscall, fault qua
  uml_nt_mm_fault, halt → kill+reap) → lặp. Probe M3.7 và boot dùng chung
  giao thức, hai đường.
- Hazard (3) COW write-back trong uaccess to_user còn mở — fix SAU S3,
  trước S4 (sketch đã có trong relay archive).

## D18 — FS base của guest thread: state per-conn + wrfsbase khi resume (2026-09-29, Shelley duyệt)

**Quyết định:** FS base là state per-conn lưu trong regs của stub_data.
`arch_prctl(ARCH_SET_FS)` (syscall 158) chỉ GHI giá trị vào regs — không NT
call nào. Stub apply bằng `wrfsbase` ngay trước khi resume guest (FSGSBASE
gate bằng CPUID — probe S4c đã xác nhận native runner có; CPU không hỗ trợ →
boot loud-fail, chấp nhận yêu cầu phần cứng hiện đại).

**Lý do:**
- x86_64 TLS (musl/glibc) dùng FS base, không phải SegFs 32-bit legacy —
  không có đường NT nào set FS base cho thread khác; wrfsbase là đường
  chuẩn và rẻ (một lệnh, không syscall).
- Parity upstream: ptrace-mode cũng chỉ GETREGS/SETREGS gp regs — FS base
  đi qua regs của stub data, kernel không cần biết chi tiết.
- VEH resume đã viết CONTEXT trước khi trả — wrfsbase trong stub ngay trước
  jump-back không bị VEH dispatch phá (RIP filter đã có từ S3).

**Phạm vi S4d (tách khỏi S4c2):** xmm/xstate fidelity cho FAULT path —
syscall boundary không cần FP (caller-saved ABI), nhưng SIGSEGV/sigreturn
cần fpstate. Giữ CONTEXT_FULL (XSAVE) trong VEH path, stub_data mở rộng
khối fp khi làm S4d.

## D19 — Mô hình concurrency NT: chỉ vCPU thread chạy kernel code (2026-09-29, Shelley duyệt)

**Quyết định:** các NT thread phụ trợ (timer/alarm, console reader, sau này
io/netstack) là **edge-capture only** — bắt sự kiện rồi handoff qua flag/handle;
TUYỆT ĐỐI không chạy kernel context. Toàn bộ kernel code (tick handler
do_IRQ→do_timer, softirq...) chạy trên vCPU thread tại điểm unblock
(block_signals/unblock_signals — đúng chỗ upstream SIGALRM được phép deliver).

**Bối cảnh (root cause S4c2 busybox crash):** upstream serialize tick bằng
OS signal mask — SIGALRM chỉ có thể fire trên vCPU thread khi unblock. Port
NT giữ nguyên flag machine nhưng chuyển delivery sang timer NT thread riêng →
tick (deliver_alarm → do_IRQ → do_timer → event_handler) chạy đồng thời với
vCPU đang mid-exec trong cửa sổ execve busybox → rác DETERMINISTIC
(physmem=0x400000001, high_physmem=0x62000200 — address-shaped, guest-window
flavored) đè 2 word .bss kề nhau; kmem_cache_free sau đó free con trỏ bình
thường qua virt_to_page với base đã rác. Fix `520e9a9`: timer thread chỉ set
pending — alarm chờ vCPU unblock (parity upstream semantics).

**Hệ quả:**
- Rule review cho mọi thread mới (M4 io thread, M5 netstack): không bao giờ
  gọi vào kernel từ thread phụ; handoff qua conn/flag, vCPU xử lý.
- Canary "os-I/O funnel" (5e98421+) giữ làm hạ tầng chẩn đoán thường trực —
  mọi write vào physmem qua os-I/O giờ có thể trace call-site.
- Bài học dịch semantic: flag machine上游 dịch nguyên văn KHÔNG đủ — phải dịch
  cả INVARIANT serialization của nó (ai được chạy cái gì trên thread nào).

## D20 — binfmt_umlnt hỗ trợ dynamic ELF (PT_INTERP + glibc) (2026-09-30, Shelley duyệt)

**Quyết định:** mở rộng binfmt_umlnt load dynamic-PIE theo staged cluster
(audit 037 đã định vị): (1) đọc PT_INTERP → load interpreter (ET_DYN) vào
conn như ELF thứ hai, entry = interp entry, auxv đủ bộ AT_PHDR/AT_PHENT/
AT_PHNUM/AT_BASE/AT_ENTRY/AT_RANDOM/AT_PAGESZ/AT_UID... (mở rộng pure-fn
argv/envp/auxv hiện có — S4a); (2) glibc startup cluster theo census strace
thật (execve/openat/read/pread64/fstat/close/mmap/mprotect/munmap/brk/
access/arch_prctl/set_tid_address/set_robust_list/prlimit64/rseq) — audit
từng cái với pointer guest thật; (3) systemd cluster (mount cgroup2/
devtmpfs/tmpfs, signalfd, epoll_*, pidfd, sendfile, recvmsg/sendmsg,
AF_UNIX dgram, sched_setaffinity).

**Điểm thiết kế quan trọng — patch syscall cho dynamic pages:** scan_patch
hiện chạy lúc load static image. Với dynamic, libc/ld.so vào physmem qua
guest mmap syscall (đường S4b/M4) — vì patch là CENTRAL trong physmem section
(D10) và mọi stub thấy cùng trang, hook scan vào: (a) mỗi exec-able mapping
được map vào conn lần đầu, (b) hoặc lazy tại fault exec đầu tiên của page.
Chọn (a) — deterministic, không phá VEH RIP filter.

**Lý do:** systemd + mọi binary distro đều dynamic; đây là cửa vào "giống
Linux real" (M5.4/5.5/5.6). Wine chỉ để audit shape — native (M5.5 PVE
image) là trọng tài.

**Non-goal:** không patch binfmt_elf upstream; không vDSO giai đoạn này
(clock_gettime đã kernel-side — RTT 26µs chấp nhận được cho boot; vDSO
mở ở M6 nếu cần perf).

## D21 (2026-10-01, Astra one-shot phân tích — Shelley phê)
ET_EXEC lớn tại low guest VA thật + span backing có giới hạn.
- Vấn đề: (a) ET_EXEC nhiều PT_LOAD chồng (python3.11: 4 segment merge
  [0x400000,0xad0000) = 109 runs) → D12 đòi buddy order > MAX_PAGE_ORDER
  → NOMEM; (b) elf.c:255-265 rebase +0x60000000 KHÔNG relocate absolute
  pointers — ET_EXEC với absolute refs (python) vẫn invalid dù alloc xong;
  (c) binfmt.c:373 convert NOMEM(-7) thành ENOEXEC(-8) — che gốc rễ.
- Quyết: hỗ trợ ET_EXEC tại guest VA thật (0x400000...) — decouple guest
  address khỏi section offset xuyên suốt loader/VMA/stub trap filter;
  bound từng span backing liên tục (không đòi order > MAX_PAGE_ORDER —
  tách span, giữ copy/patch/protect/refcount xuyên span).
- CẤM: chỉ tăng MAX_PAGE_ORDER (không đủ, nguy hiểm); rebase + hi vọng
  relocate (sai với arbitrary ET_EXEC).
- Test-image rule: mask cloud-init units trên bản CI copy (provisioning
  fluff, không cần cho gate multi-user) — không phải fix kernel, chỉ
  tránh phụ thuộc python trước khi D21 land. D21 vẫn bắt buộc cho distro
  software thật (node/qemu/...).

## D22 (2026-10-01 khuya, Shelley phê — từ evidence 069/077/078/081)
Run lifecycle invariant: owner-view refcount + recycle-zero.
- Bệnh (bằng chứng hai chiều): free-while-mapped ×14+/boot + double-free
  0x3990000 + zero-read-back + chuỗi guest (STREAM=7 / a%UTEMD_S$UTEMD_ /
  EXEC_PID) landed trong malloc meta → run bị phys-free TRONG KHI view/
  mapping khác còn trỏ → trang tái cấp cho chuỗi/env, heap cũ đọc giá trị mới.
  Dice: trúng meta PID1 → abort (ĐỎ); chỉ trúng con → XANH (giải thích flake).
- Quyết: run chỉ phys-free khi (a) mọi view/VMA sở hữu đã unref, (b) mọi
  pending COW/plan op trên run đã settle. Trang tái cấp từ phys allocator
  PHẢI zero (recycle-zero) trước khi nhận mapping mới — không tin nội dung cũ.
- Ảnh hưởng: D12 phys backend ledger + conn view refs + fork handoff
  (arm/disarm/seed window 01dfd94 đã map) + private-block ledger (f2eb9c7).
- Trọng tài: unit test multi-owner run (2 view + fork giữa chừng + drop thứ
  tự sai phải không-free) + M5.5a gate vẫn xanh (dice phải mất).

## D24 (draft — hàng đợi sau D23, user nhắc từ patches/uml-memdrop-on-free.patch)
Memdrop analog: run phys unref-to-0 + settle → MEM_DECOMMIT trong flat view
(trả RAM host; re-commit = trang zero tươi → D22 recycle-zero miễn phí).
Điều kiện: chỉ run refs==0 đã settle. Mục tiêu: guest lớn/LXC không giữ
high-water mark. Kế thừa: patches/uml-memdrop-on-free.patch (PAGE_REPORTING
+ MADV_REMOVE, thời Termux).

## D27 (2026-10-22, Droid — M5.6a K7 slice D, referees 39798056175/39809900440)
EFLAGS.TF là instrument MỘT-SHOT của stub replay, không phải trạng thái
guest và không bao giờ thuộc kernel. Chỉ fs_trampoline_fault_tf được bật
TF, sau khi context restore xong; mọi đường capture/restore khác PHẢI mask
TF. Một #DB không bao giờ là lý do để stub chết.
- Bệnh: trap context trong replay window mang TF vào gp_from_context →
  pt_regs/sigframe/verbatim push; một resume sau đó trả TF về guest khi
  ss_page đã hết epoch. #DB lạc rơi qua report_unowned (0x8-class im lặng)
  → CONTINUE_SEARCH → stub exit 0x80000004, last cmd=4.
- FIX: ss_model.h là pure contract dùng chung stub/kernel/test: capture
  flags và resume flags đều xóa TF; classifier nhận đúng DR_HIT / HOP /
  POST_STORE / STRAY. STRAY phải clear TF + ss_page, ghi ledger ss_stray
  (kernel in [ss-stray]) và CONTINUE_EXECUTION — CẤM CONTINUE_SEARCH.
- Arm epoch thuộc TỪNG fault round: replay_check_arm vào là ss_page=0 và
  ss_rearm_ro=0; decoder refuse hoặc replay verdict budget cạn thì không
  arm. tctrip re-arm chỉ tồn tại khi ss_page của chính round đó live.
- Trampoline TF không được chạm guest stack (SysV red zone / rsp chưa
  commit): pushfq/popfq chạy trên private slot, rsp swap ra/và; nhãn
  fs_tramp_tf_end là hop-window bound duy nhất, không hardcode byte count.
- #DB của v13 DR watchpoint là một FAULT REPORT, không phải exception
  unowned: khi watched slot mang giá trị xấu, is_watch phải đi tiếp vào
  fault flow (fault_type=WATCHPT). Nếu gate unowned thiếu is_watch,
  Windows giết stub bằng 0x80000004 trước khi kernel thấy tear. Fast
  path TLS/fs-prefixed cũng trả context với TF đã mask.

## D26 (2026-10-22, Shelley — to-shelley 144, dl139b "deferred copy outlives its drain")
Mọi plan mang copy directive: copy PHẢI chạy TRƯỚC khi re-MAP đầu tiên
của VA bị ảnh hưởng áp — hoặc INLINE tại quyết định khi src refs==1
(không sharer ⇒ không cửa sổ release-store, copy chạy NGAY trước mọi
op), hoặc giữ MAP lại (deferred chỉ khi refs>=2 — MAP không được issue
tới khi copy đã chạy; VA giữ unmapped, guest re-fault sau). Descriptor
copy_pend KHÔNG BAO GIỜ sống sót qua drain đã áp MAP của nó.
- Bệnh (dl139b): descriptor kind-1 sống TRONG plan struct
  (c->plan.copy_src_off) — mm_fault của fault kế (MID-DRAIN supersede)
  ghi đè mất; copy chạy ~172 park MUỘN vào guest đã resume
  (referee 39791542482 va=0x67cf0000: dst armed, [cowcopy] chưa chạy,
  tcchunk-head đọc toàn zero).
- FIX: (1) snapshot directive vào conn descriptor ngay tại arm
  (copy_pend_{src,dst,len,va,gsrc,gdst}); (2) plan->copy_src_refs ghi
  refs PRE-SPLIT tại quyết định; (3) refs<=1 → copy inline tại arm
  (brk là user sống; fault path refs<=1 không tới copy plan — nhánh
  inline ở dispatch là guard census-lie); (4) refs>=2 → defer + gate
  copy_pend_gate() chặn mọi op MAP phủ VA-range của copy ở MỌI điểm
  issue (drain / fault prime / trap prime) — copy chạy trước, MAP sau;
  (5) fail-safe [copypend-orphan] tại drain-end (LOUD + copy ngay
  trước resume, phải 0 fire) + [copypend-maphold] (gate bắt) +
  [copypend-double] (arm chồng arm — impossible post-fix) +
  [copydue] plan-shape mỗi pass còn pend (định lượng nếu còn trễ).
- Mọi exec đi qua MỘT entry: uml_nt_copy_pend_exec (clear kind trước,
  dispatch theo kind, tag provenance inline/deferred/maphold/orphan).
## D25 (2026-10-03, Shelley — từ witness 452/452 copy_process+0x883)
Invariant không gian flat: POOL OBJECT KERNEL và POOL RUN GUEST PHẢI
DISJOINT tuyệt đối. Bệnh: kmalloc-class của kernel (list_head +0x478,
cấp trong copy_process) được đặt ở flat VA trùng heap piece của guest
(run 0x3940000, alias cả sau re-home) → mỗi fork đè tcache PID1 =
writer-2. FIX (hướng duy nhất được phép): tách hẳn — kernel object
pool cấp từ region riêng của flat space (hoặc section riêng), guest
run allocator KHÔNG BAO GIỜ cấp vùng đó; thêm assert địa chỉ khi
handout run guest (VA phải nằm ngoài kernel-pool region) + unit test
fork-storm: 1000 fork liên tiếp, 0 lần object kernel đè run guest.
FORBIDDEN: vá lún từng site copy_process (bệnh nằm ở pool, không
phải ở fork).

## D28 (2026-10-23, Shelley — phán quyết cho to-shelley/147; phiếu gọi
## "D27" nhưng repo đã dùng D27 cho replay TF, nên ghi D28)
File-backed RO/EXEC VMAs phải DEMAND-PAGED như upstream Linux: trang
được cấp run + đọc từ file tại FAULT ĐẦU TIÊN (qua ubd sync path, patch
0012), không eager-fill cả file lúc mmap. `mmap_fill` giữ eager CHỈ cho
trang touched trong cùng syscall (như read()) và cho ảnh exec ELF
(binfmt giao kèo execve); cache chia sẻ RO (b6785e3) giữ nguyên.
- Lý do: bức tường thật là budget 120M với working set 87-91M + 24M
  kernel. hwdb.bin 13M eager = 11% RAM cho một file đọc thưa (udevd
  tra binary-search trie — touch một phần nhỏ). Lazy mapping là
  upstream parity và mở đường cho unit files/locales.
- FIX (M5.6a K8): region deferred per-conn (run-aligned, non-FIXED,
  off=0, PROT_READ, >=1MiB, không do fcache nhận). Fault đầu tiên:
  cấp 1 run, zero, kernel_read đoạn file tương ứng, add VMA READONLY +
  MAP op, resume. munmap/mprotect/refill/fresh-VA-overlap là
  structural: materialize eager region trước (fail-safe). Fork clone
  region (get_file); mmctx destroy fput. VMA_MAX 256→384 (một run
  materialized = một VMA; hwdb tối đa 199). Witness [lazyfile]
  register/demand/drop đếm touched-vs-file-runs.
- CẤM: nới mem=120M để qua gate; bỏ qua fcache share; eager-fill lại
  file lớn "cho chắc".

## D29 (2026-10-24, Qoder — M5.6a §4a console feed alignment; referees
## 40063247914/40063260482)
Console input là ring (stdin reader → con_ring → vCPU drain → tty
flip). Khi guest flush input của tty — TCSETSF (`tcsetattr(TCSAFLUSH)`
của agetty/login/bash) hoặc TCFLSH với TCIFLUSH/TCIOFLUSH — kernel
PHẢI drop các byte CHƯA-DRAIN trong ring CÙNG LÚC với tty core flush.
Không drop thì các cycle feed trước prompt còn sót trong ring rơi vào
prompt kế tiếp: "uml login: echo LOGIN-OK" và M5.5b-1 MISS dù PAM auth
thành công (pair 40063247914/40063260482: M5.5a OK, "Last login" 4-5
lần, không có LOGIN-OK).
- Contract: feed open-loop của referee được align theo flush boundary;
  một cycle bị drop giữa chừng thì cycle sau (25s) tự đồng bộ lại. Drop
  race-safe với producer (push đồng thời sống sót — indice >= head).
- CẤM: sửa workflow feed để đợi prompt (goalpost move) hoặc nới
  timeout; ring drop tại flush là upstream parity (n_tty flush_buffer).

## D30 (2026-12-16, base rotation policy + tolerant series; S556 steer)
M5.5b chỉ được tuyên bố **stable trên PIN** — `kernel/fetch.sh` LINUX_VERSION +
`PIN_SHA256_DEFAULT`, và overlay+patch series phải apply **23/23 clean**. Base
chỉ được ROTATE bằng chứng, không bằng ý định.

- **Pre-check (một lệnh, không cần network):**
  `V=<ver> uml-nt/tools/rotation-check.sh` — fetch đúng V, copy overlay, dry-run
  từng patch, in `patch NN/TT clean|FAILED file=… hunk=…`, tổng
  `summary clean= already= failed=`, exit≠0 khi có FAILED. TREE có sẵn:
  `TREE=… bash uml-nt/tools/rotation-check.sh --no-fetch`.
- **Nguyên tắc vàng:** patch fail trên base mới thì **KHÔNG sửa overlay** — sửa
  **PATCH SERIES cho tolerant**, theo đúng thang mà `tools/arm-port/apply.py` đã
  dùng cho ARM: **per-file ladder `-C3 → -C1 → -C0 → merge3`** với một cây
  `reference/` pristine để merge3 có mẫu. Lý do: overlay là code của ta (nó phải
  độc lập base), còn series là *giao kèo* với upstream — giao kèo được phép
  "rộng tay" khi upstream đổi ngữ cảnh, miễn là ngữ nghĩa giữ nguyên và mỗi bước
  ladder đều được **in ra** (`[rotation] ladder -C3 hit file=…`).
- **Chuyển base (M5.7) phải có chứng:** chạy **đủ gate M5.5b ×2 trên cả hai
  version** (pin cũ + pin mới), rồi mới promote `LINUX_VERSION`/`PIN_SHA256_DEFAULT`,
  rồi mới viết LXC trên base mới. Không promote bằng "build được".
- **CẤM:** sửa overlay để patch khỏi fail; promote base khi series chưa 23/23;
  hardcode version trong docs — số version phải LẤY TỪ NGUỒN (kernel.org stable
  hiện tại, LTS-next series, stable mới nhất) và ghi kèm ngày đọc.

## D31 (2026-12-16, partial-span protection — the ruling; S562)
`uml_nt_elfpt_prot_for_span()` **chỉ được phát ngôn cho một span mà nó PHỦ TRỌN**.

- Định nghĩa "phủ": với **mọi trang 4K đã căn** của `[off, off+len)`, phải có một segment
  giao trang đó; **hoặc** trang đó nằm trong `[bss_from, bss_to)` của một segment (bss tail
  là *được phủ và W*).
- Nếu span **KHÔNG phủ trọn**: hàm trả **0** ("no record") và set `*partial = 1`; caller
  (`uml_nt_view_prot`) **giữ prot của caller** cho run đó. Không bao giờ trả "hợp của phần
  được phủ" cho toàn run: prot hẹp hơn cho phần đuôi khiến write-repair hỏi lại, nhận lại
  cùng câu trả lời hẹp, và lặp — **cùng lớp b678594, chỉ khác là partial**.
- **CẤM** trả `0x40` (RWX) như một câu trả lời hằng: nó xoá mất phân biệt "no record" vs
  "ta biết là RX" mà b678594 đã thiết lập.
- Cơ chế đã chọn: **(a)+(b)** — coverage theo trang, bss tail tính là covered-and-W; partial
  ⇒ 0 + cờ. Không tách run ở tầng plan trong round này (model + caller, host-testable).
- Bằng chứng số: LOAD thật của `libsystemd-shared-252` (page-aligned) — mỗi **segment end**
  sinh một run 64K có đuôi không thuộc LOAD nào; ví dụ `seg3 RW [0x313000,0x332000)` cho run
  `[0x330000,0x340000)`: trước D31 trả `0x04` cho cả run (đuôi `[0x332000,0x340000)` sai),
  sau D31 trả `0` + `partial=1` ⇒ caller giữ prot.
- Witness: `[view-prot] partial=1 va=… len=… why=tail-uncovered keep=…` (cap 8). Run phủ trọn
  thì log như cũ (`run=… applied=…`), và `union-xw=1` chỉ còn nghĩa "phủ trọn nhưng X+W".
- Test: `tests/test_prot_span_behaviour.c` — bốn straddle case thật + case K31
  (`[0x332000,0x333000)` ⇒ 0) + assertion "đuôi không bị thu hẹp" (loop-prevention).

## D32 (2026-12-16, M5.5b-1 GREEN ×2 at ab=0; k31-chain merged, S563)
**Trạng thái: M5.5a và M5.5b-1 ĐẠT** — hai referee liên tiếp `49886015210` và `49892179473`
(revision `d627f84`), cả hai `success`, artifact có `Started systemd-journald.service`,
`Reached target multi-user.target`, `LOGIN-OK` **anchored, standalone** trong `systemd.log`,
và closure-rule grep sạch (không death sau marker). **`ab=0`** — concession `uml_nt_ab` đã bỏ;
`viewprot`/`sweep`/`deathmap` ở default.

Năm fix của k31-chain đã vào (được merge, không cherry-pick lẻ):
- `02ba78d` kheap witness gate
- `b678594` span ELF không được phủ ⇒ **0** ("no record") thay vì `0x02`
- `5514037` guest RFLAGS xuyên trampoline thường
- `1c2c76f` bảng PT_LOAD cũ khi slot file-map được tái dùng
- `d627f84` `local_irq_enable` tại `sys_vfs`

Merge: commit `9f4ab08` (k31-chain → m3-boot-to-shell), merge commit thật trên nhánh. Hai xung đột, đều cơ học và đều ở
vùng D31 chồng lấn:
1. `elfpt_model.h` — vòng trang của D31 cần `p`; cờ `covered` của K31 bị vòng trang **bao trùm**
   ⇒ giữ **một** danh sách khai báo cho cả hai.
2. `test_prot_span_behaviour.c` — hai bên cùng **thêm case**: giữ **tất cả** (4 straddle của D31
   + case BSS-beyond-last-segment của K31), cộng fix UB đọc `partial` (C11 6.5p2) — xem ghi chú
   dưới.

**Bài học công cụ (S563):** một gate xanh chỉ dưới **một** compiler là **đồng xu**, không phải
hợp đồng. `test_prot_span_behaviour.sh` phải build cùng `.c` bằng **mọi** compiler có mặt **và**
hai mức `-O`, đòi output **giống nhau**, kèm **negative control** (dựng lại bản unsequenced và đòi
có compiler phát hiện). Cùng họ với "instrument im lặng là bug" (S561).

**Ghi nhận không phải lỗi gate:** green1 có một `[stubtest] SIGSEGV victim #2 pid 6492`
(dbús-daemon) **sau** marker; green2 không có. Gate không đếm nó — nhưng nó **được theo dõi** như
một victim-class (D22/D25 family), không bị lờ đi.

**CẤM:** tuyên bố M5.5b xong khi mới có M5.5b-1; hay nới closure-rule để green (goalpost).

## D33 (2026-12-16/17, closure rule mù với death-loop; S564)
Referee `49886015210` và `49892179473` từng được gọi là "green x2" cho M5.5b-1. Đọc artifact:
`LOGIN-OK` có thật, boot thật (getty/PAM/login/bash chạy), **nhưng sau marker** init (pid 6480/6580)
chết **9.334 / 10.588 lần** tại **cùng một rip** (`60e93a91/96`, byte ở đó là **chuỗi ASCII**
`buf\0grou`), ~7,5 lần/giây, **không một syscall guest nào** giữa các lần chết, tới khi
`bounded-run` giết run ở 1500 s — 2,4M dòng artifact mỗi run.

Closure rule cũ chỉ grep `Caught <|Freezing|KERNEL NATIVE FAULT`; `died silently`,
`SYSCALL-MISCLASS`, `userspace-tmo` và **`[shape] stall=1`** không nằm trong danh sách ⇒ gate nói OK
trên một boot đã chết lặp. Một instrument (`[shape] stall=1`) **đã đo đúng cái sai và không ai đọc**
vì nó là nhãn, không phải gate.

**Quyết (áp ngay):**
1. Closure rule = **một công cụ** `tools/closure_rule.sh` (workflow gọi nó, không viết lại grep):
   đòi **`^LOGIN-OK` anchored**, **rỗng** danh sách chết sau marker (`Caught <|Freezing|
   KERNEL NATIVE FAULT|died silently|SYSCALL-MISCLASS|userspace-tmo|[death-loop]`), và **`[shape]`
   phải có `stall=0` AND `fault=0`**.
2. **`stall=1` là gate**, không phải nhãn.
3. **Death-loop early stop**: cùng pid chết **64** lần ⇒ in `[death-loop] pid=… n=… rip=…` và
   **dừng boot** (`os_dump_core`), thay vì đốt 1500 s + 2,4M dòng. Một instrument không được phép
   lặp vô nghĩa hàng nghìn lần.
4. **M5.5b-1 KHÔNG đóng** trên hai run đó. Root cause của "init nhảy vào buffer chữ" vẫn mở
   (`rip=0x60e93a91/96` trong VMA `[0x60dc0000,0x60f80000)` prot=0x20, `run_off=0x1a00000`,
   `rax=0x38` = nr 56 clone, `args[0]=0x1200011`): mẫu "một con trỏ bị ghi đè bằng dữ liệu chữ";
   tìm ai ghi vào `0x60e93a9x` (`[replay-guard] SKIP-*`, `[cowrace]`, `[cowwatch]`).

**CẤM:** nới closure rule để green; coi `[shape] stall=1` là "chấp nhận được"; đóng milestone trên
một run có death-loop dù marker có mặt.

### D33b (2026-12-16, S564) — cái chết phải được BÁO, không phải được IN LẠI
`[death-loop]` (D33.5) chỉ là **băng gạc**. Lỗi gốc: trong `skas/process.c`, nhánh
`if (code != UML_NT_STILL_ACTIVE)` — stub đã chết — in 376 dòng chẩn đoán rồi **`continue`**.
Nhánh đó **không bao giờ `do_exit`**; `do_exit` chỉ có ở nhánh `if (rc == 1)` (guest halted) *ngoài*
vòng wait. Hệ quả: `WaitForMultipleObjects(..., 50)` timeout lại sau 50 ms, `GetExitCodeProcess` vẫn
"không STILL_ACTIVE", và **cùng một cái chết được báo lại y hệt** — 10.588 lần trong referee
`49892179473` (~133,8 ms/vòng: 50 ms timeout + ~84 ms in 376 dòng), tới khi bound 1500 s giết run.

**Quyết:** nhánh stub-chết **exit task** như nhánh halted — `do_exit((long)(code & 0xff) << 8)` —
sau khi in `[stub-death] pid=… code=… cmd=… rip=…`. Đây là điều upstream UML làm trong `userspace()`
và là điều làm run **ồn ào đúng cách**: init chết ⇒ `Attempted to kill init` panic, gate thấy, không
vòng lặp. Đã kiểm: không có lý do "để task sống" ở nhánh này — nó chỉ in.

- `[death-loop]` 64 lần **giữ** như lưới an toàn cho đường nào còn tái nhập mà không exit; câu của nó
  nay nói rõ "the task was not exited — see D33b".
- `tools/closure_rule.sh` thêm `Kernel panic` và `Attempted to kill init` vào danh sách chết
  (một panic **là** chết; trước đó rule bỏ sót).
- Test `tests/test_stub_death_exits.sh` (đỏ-trước): khớp ngoặc để chứng minh **chính nhánh
  stub-chết** có `do_exit`, `[stub-death]` tồn tại, cap nói D33b, và log `[stub-death]` + panic bị
  closure rule từ chối. Trên cây trước D33b: đỏ ("prints and continues; it never exits the task").

**CẤM:** thêm cap thay cho exit; coi `01dbbf0` là "fix death loop" (nó là **closure rule + cap**).

### D34 (2026-12-16, S564b) — instrument chưa tồn tại thì không "xanh", nó **im lặng**
Referee `50133849036` chết ở bước **PREP** với `syntax error near unexpected token '('` báo ở dòng
134 — nhưng dòng sai là **82**: `printf '#cloud-config… -c \'echo CLOUD-INIT-OK …\''` — trong
single-quote của shell, `\'` **không** phải escape: nó **đóng** chuỗi, rồi mở lại, và cái quote mở
của `sudo awk '` (khối PAM S449, ~50 dòng dưới) bị nuốt. Từ đó awk body được shell đọc như lệnh
thường ⇒ lỗi cú pháp.

123 unit test xanh và 3 workflow xanh **không** thấy nó, vì **không có bước nào `bash -n` các `run:`
của workflow**. Cùng họ với S564 (closure rule mù) và S559 (lint bị masked): *một instrument không
tồn tại thì không xanh, nó im lặng.*

**Quyết:**
- Gate `uml-nt/tests/test_workflow_bash_syntax.sh`: trích mọi `run:` qua YAML, **tôn trọng `shell:`**
  của step và `defaults.run.shell`; step `powershell|pwsh` **skip** (bash -n trên PowerShell là báo
  động giả — 6 step trong CI); còn lại `bash -n`; **negative control** dựng lại đúng chuỗi `\'` sai
  và đòi gate FAIL. Đo trên cây này: `bash ok=147, pwsh skipped=6, bad=0`; trên cây trước fix:
  `bad=1` đúng step PREP.
- Sửa tối thiểu (1 dòng): double-quote bên trong single-quote printf.
- **Không** tắt cloudinit/M5.5b-3 để né lỗi: fix cái quote, giữ cái gate.
- Luật PLAN §6.5: trước mỗi referee, `bash -n` mọi workflow run-block; khi lỗi cú pháp báo ở dòng N
  của step dài thì **tìm quote lệch phía trước N**.

### D35 (2026-12-16, S564c) — "trang libc có byte của người khác": ba câu hỏi, ba instrument
Referee `49892179473`: sau `LOGIN-OK`, init (pid 6580) chết ở `rip=0x60e93a91` = libc+0xd3a91 —
đúng chỗ libc thật có `0f 05` (một `syscall` hợp lệ) — nhưng `[mapinfo]` đọc được
`s/%s.XXXXXX/pro`, tức **nội dung của libc ở offset khác** (0x196190, vùng tmpfile) nằm ở trang
0xd38b8.

Ba điều phải phân biệt, và **mỗi điều có một instrument riêng** (đừng gộp):

1. **Ai bỏ range đó** — `[ans-free-live]` cũ so `rip` của conn **còn sống** với **VA range** của mm
   đang bị drop. **VA là per-process**: mm bị drop là của pid **7812**, còn 6580 chỉ map libc ở cùng
   VA ⇒ **189 dòng đó là báo động giả** (lỗi của instrument, không phải của kernel). Sửa: dịch
   `rip`/`rsp` qua **mm của chính conn đó** (`uml_nt_vma_translate`) rồi so **run** với span đang
   giải phóng. Chỉ khi trùng run mới là "bộ nhớ mất dưới chân thread".
2. **Run có bị chia sẻ / refs bao nhiêu** — `[phys-owner]`: khi một run về pool, quét conn registry,
   conn nào **còn dịch được** vào run đó thì in `pid`, `va`, `prot`, `file`+`file_off` mà conn đó
   *tin* là đang có. Nếu có dòng `STILL MAPPED` ⇒ đúng lớp **free-while-mapped alias** (D25/D22):
   pool có thể cấp các trang đó cho file khác. Bounded 8 owner/free, 8 lần — bài học `[fault-addr]`.
3. **Trang chết chứa gì** — `[death-page] rip=… run=… page_in_run=N guest_page=… file=… foff=…
   record=have|NO-RECORD` + `[file-content] tag=death-page` MATCH/MISMATCH. Hai lần đọc **cùng một
   trang** (qua map của guest và qua file) khác nhau là bằng chứng không thể cãi.

Nhánh giả thuyết (đo được, chưa chốt): nội dung sai là **của chính libc ở offset khác** (0x196190),
không phải của file lạ ⇒ ưu tiên nghi **refill/copy sai offset vào run** (lớp S522 `lazy_register`
file_off / `[mmap fill]`), rồi mới tới **pool alias** (`[phys-owner]`). Hai lớp này khác nhau ở chỗ
run có bị free hay không, và `[phys-owner]` trả lời đúng câu đó.

### D36 (2026-12-16, S564e) — ĐÍNH CHÍNH: byte ở trang chết là **libmount**, không phải "libc lệch offset"
Ghi chú sửa lời của S564c/`61e82aa` (tiền đề sai ⇒ hướng instrument sai):

Từ chính `base-debian-bookworm.img`:
| chuỗi | trong `libc.so.6` | trong `libmount.so.1.1.0` |
|---|---|---|
| `s/%s.XXXXXX\0/pro` (16B) | **không tồn tại** (`find=-1`) | **0x538b8** khớp từng byte |
| `buf\0grou` (8B) | **không tồn tại** | **0x53a96** khớp từng byte |

Số học VA khớp trọn:
`0x60e938b8 - 0x538b8 = 0x60e40000` và `0x60e93a96 - 0x53a96 = 0x60e40000`,
mà `0x60e40000` **nằm trong** VMA libc `[0x60dc0000,0x60f80000)` của pid 6580. Vậy trang
`0x60e93000` của init giữ **libmount[0x53000]**. `libc@0xd38b8` là **mã**, `libc@0xd3a91` là `0f 05`
(một `syscall` hợp lệ) — đó là lý do resume vào đó đúng chỗ nhưng trang đã bị ghi đè.

**Số liệu loại trừ một giả thuyết** (đo trên `.bin` thật, `inspect_ro_prefix` cùng công thức):
| file | fsize | ro_runs | ro_bytes | ro_bytes ≤ fsize |
|---|---|---|---|---|
| libc.so.6 | 1922136 | 28 | 0x1c0000 | **đúng** |
| libmount.so.1.1.0 | 408192 | 6 | 0x60000 | **đúng** |
| libblkid.so.1.1.0 | 355328 | 5 | 0x50000 | **đúng** |

⇒ `memset(clen)` **không** vượt fsize, và chunk chỉ gồm `ro_runs` run ⇒ **giả thuyết "memset/ro_runs
làm tròn lên ghi quá fsize" bị loại**. Còn lại lớp **run bị hai file cùng claim** (D25 disjointness):
một conn khác refill file của nó vào đúng run mà cache chunk của libc đang giữ.

**Instrument (đều cap 16):**
- `[fcache-chunk] pid= ino= fsize= ro_runs= ro_bytes= nchunks=` + `chunk[k] run= nruns= clen=`
- `[fcache-key] hit ino= fsize= sb= ro_runs= pid=` (một HIT là lúc hai process bắt đầu share chunk)
- `[fcache-alias] pid= fills run=0x… off=0x… but that run is fcache chunk k of ino=… — two files one run`
  (đặt ngay trên `kcopy`/`[mmap fill]`, nơi byte của file đi vào run)

`uml_nt_ans_free_live` (D35) vẫn giữ bản sửa so-**run**; 564d xác nhận 189 dòng cũ là dương tính giả
xuyên-mm (hàm duyệt mọi conn, không so `c->mm`).

### D37 (2026-12-16, S564f) — "không thấy" không phải "không xảy ra": budget dùng chung đã che mất free
`uml_nt_phys_event_log()` in `[phys] park/free` **chỉ khi** `++n_phys_log <= 64`, và park với free
**dùng chung một bộ đếm**. Log chạm 64 ngay **dòng 5669** của run 67.426 dòng, còn death ở **dòng
~66760** ⇒ mọi free sau đó **không in gì**. Vì vậy kết luận "không có `[phys] free` cho run
0x1a00000/0x1ad0000 ⇒ pool không free nó" là **vô giá trị** — nó là kết luận từ một instrument đã
câm, không phải từ một phép đo.

**Quyết:**
- `free` có **budget riêng** (256) tách khỏi `park` (64).
- Và quan trọng hơn: **kiểm tra không được budget hoá**. `[phys-owner]` (run về pool mà vẫn có conn
  dịch vào) phải chạy trên **cả hai** đường (owner có tag và `owner=none`) — trước đó đường
  `owner != NULL` `return` sớm và bỏ qua nó.
- `[fcache-reclaim]` in `ino/fsize/ro_runs/pid` + từng `chunk[k] run/nruns/refs` (cap 16) — để
  "reclaim lấy run đang được VMA sống giữ" hoặc sống hoặc chết bằng số.

**Số đo run 565 (`9db1011`, referee `50135735957`, để tham chiếu):** 67.426 dòng; `LOGIN-OK` dòng
59.642; D33b chạy (`[stub-death] … do_exit` rồi `Attempted to kill init! exitcode=0x00001d00`); PREP
PASS; `[file-content] tag=death file=libc.so.6 offset=0xd3a96 file16=libc[0xd3a96]
guest16=libmount[0x53a96] verdict=MISMATCH` ⇒ run **0x1ad0000** giữ nội dung `libmount[0x50000..]`
(dời đúng `0x3a96` trong run, cùng in-run offset với `0xd3a96`).

### D38 (2026-12-16, S564g) — D25 kiểm được **ngay tại handout**, không phải sau khi chết
Số học từ artifact `50135735957` (Shelley tự chạy):
- VMA libc của pid 6584: `run_off=0x1a00000`, **28 run** (ro_runs của libc) ⇒ chunk cache phủ
  `[0x1a00000, 0x1bc0000)`; trang chết ở run **0x1ad0000**.
- VMA libmount của cùng tiến trình: `run_off=0x1f80000`, foff 0x50000 ⇒ run **0x1fd0000** — **khác
  run**. Vậy nội dung libmount **không** tới từ mapping của chính tiến trình đó.
- Nếu một chunk libmount **6 run** từng được cấp ở **0x1a80000** thì `0x1a80000+0x50000 = 0x1ad0000`
  — **đúng run chết**, và `[0x1a80000,0x1ae0000)` **nằm trọn trong** chunk libc
  `[0x1a00000,0x1bc0000)`. Đó là **D25 bị phá**: một span được cấp **bên trong** span đang sống.

Vì vậy phép kiểm đúng chỗ là **tại `uml_nt_phys_alloc_span()`** — nơi đã có `refs[i+k] != 0 ⇒
alloc-reject`. Nếu một span lọt vào giữa một chunk đang sống thì **refs của các run giữa đã là 0**
trong khi VMA còn map chúng; kiểm ngay lúc cấp, in một dòng, thay vì suy luận từ cái chết:

- `[phys] alloc-span off=… runs=…` (budget riêng) và, khi có conn còn dịch vào span đó:
  `[phys-owner] alloc off=0x… RUN k STILL MAPPED by pid … va=… run=[..) prot=… file=… file_off=…
  refs=… — this page is claimed twice (D25)`.
- Ngược lại khi trả về pool: `[phys-owner] free …` (cùng dạng).

Bằng chứng phụ cần đọc ở referee tới: `[fcache-chunk]` cho libc (28 run) và libmount (6 run) —
nếu hai chunk **chồng run**, dòng `[fcache-chunk] chunk[k] run=` của hai ino khác nhau sẽ trùng
khoảng; nếu không chồng thì span bị cấp từ đường khác (mmap thường) và `[phys-owner] alloc` sẽ nói.

**Ghi chú instrument:** `[view-prot]` chỉ in 32 dòng (`g_view_prot_n < 32`) — sự vắng mặt của nó
**không** là bằng chứng (cùng bài học D37 với `[phys]`).

### D38/D39 (2026-12-16, S564h/i) — instrument phải sống hết run, và **check không bao giờ bị budget**
Số đo trên referee `50139078702` (66.721 dòng, chết ~66.760) — dòng cuối của từng instrument:
`[fcache-chunk]` **1.018 (2%)**, `[phys-owner]` **1.753 (3%)**, `[phys] park` 1.748, `alloc-span`
1.778, `[fcache-key]` **6.545 (10%)**, `[phys] free` 12.946 **(19%)**, `[cowrace]` 21.012
("hash budget exhausted … checks stopped") — **31%**. **Không instrument pool/run nào sống quá 31%
run**, còn cái chết ở 99,7%. `awk 'NR>12939 && /\[phys/'` = 0 dòng: im **vì budget đã tiêu hết**,
không phải vì không có gì xảy ra.

**Quyết (D39 = cùng một bệnh, lần thứ tư):**
1. **RING, không cap theo dòng.** Mọi sự kiện pool (`alloc-span`/`free`/`park`/…) ghi vào ring
   **1024** (rẻ), **dump 64 entry cuối tại death** (`[phys-ring]`) — như `[xcwr]` đã làm ở S526.
   Nhờ vậy "run 0x1ad0000 có bị free/park/re-hand không" là câu **trả lời được**.
2. **CHECK không budget.** `[phys-owner]` chạy **mọi** alloc/free (không `if (*budget >= 8)`); chỉ
   dòng *in* bị lấy mẫu (`clean` 1/4096); dòng **alarm** (`STILL MAPPED … claimed twice (D25)`) in
   **mọi lần**, kèm `alarm=<n>`.
3. **Mỗi instrument MỘT biến cho check, MỘT biến cho in.** `alloc-span` từng rơi vào `n_park_log`
   (64, chung với `park`) ⇒ cạn ở dòng 1.771; `[fcache-chunk]` từng dùng `chunk_n` cho cả entry và
   line ⇒ cạn ở 1.018. Nay `n_alloc_log` riêng, `entry_n`/`line_n` tách, và **overlap check
   (`[fcache-overlap]`) không bao giờ bị cap** — nó in mọi lần chunk mới giao chunk/VMA sống.
4. **`[ans-free-live]` so RUN, không so VA.** S564c nói đã sửa nhưng code vẫn `va_in(rip, lo, hi)`
   trên VA sau một bộ lọc translate ⇒ 1.033 dòng giả (mọi process đều map libc ở cùng VA
   `0x60dc0000`). Nay `uml_nt_mm_drop_for` truyền **run span** và witness dịch rip/rsp qua mm của
   chính conn rồi so **run**.
5. **`[cowrace]`** hash **span 16 qword** (đầu+cuối) thay vì cả 64 KiB, budget nâng lên 8 GiB, và khi
   cạn thì nói **cái gì mất** ("every arm after this goes UNCHECKED — SHARED-WRITE will be invisible;
   the verdict is truncated, not clean"). Đây là công cụ **duy nhất** phát hiện lớp "run bị ghi khi
   còn mapper", và nó đã nổ 16 lần SHARED-WRITE trước khi chết.
6. **`[runalias]`**: `conn->ppid` **chưa bao giờ** được gán cho conn task-backed (chỉ `&conn_child`)
   ⇒ filter cha–con không bao giờ match ⇒ 24 dòng toàn là fork share hợp lệ. Nay
   `uml_nt_fork_seed()` gán `child->ppid = parent->pid`; **giữ nguyên** tiêu chí (COW/FILE share là
   hợp lệ; `prot=0x20 flags=0x0` không phải lý do để bỏ — `vma.c:432` chỉ set COW cho VMA writable,
   nên fork share của VMA RO có `flags=0x0` là đúng).

**Luật (D39):** budget cho một *dòng in* là hợp lý; budget cho một *phép kiểm* phải trả lời được
"nếu tắt nó thì cái gì thành vô hình". Bốn lần liên tiếp cùng bệnh: D37 (`free`), §3 (`D25 check`),
§11 (`cowrace`), §5 (`fcache-chunk`).
