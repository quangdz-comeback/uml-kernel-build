# PLAN — uml-nt: base rotation (M5.7) và đường tới M5.5b stable

Tài liệu này chỉ chứa **kế hoạch base rotation**. Quyết định kiến trúc ở
`ARCHITECTURE.md` (D30), trạng thái từng round ở `STATUS.md` (local-only).

## 0. Hiện trạng pin (M5.5b)

- Pin: `kernel/fetch.sh` `LINUX_VERSION` + `PIN_SHA256_DEFAULT` (**6.18.62** tại
  thời điểm viết), overlay + **23** patch.
- M5.5b chỉ stable trên pin này; mọi số đo referee chỉ có nghĩa trên pin.

## 1. Trước khi đóng M5.5b — base-rotation pre-check

Một lệnh trả lời "pin mới có apply sạch không":

```
V=<version>        uml-nt/tools/rotation-check.sh          # fetch V rồi kiểm
TREE=<tree>        uml-nt/tools/rotation-check.sh --no-fetch
SHA256=<tarball>   (tuỳ chọn) cùng V khi pin chưa có trong fetch.sh
```

Kết quả phải đọc được như một câu: `summary clean=N already=M failed=K` +
`verdict: CLEAN|NOT CLEAN`, và mỗi FAILED có `file=… hunk=…`.

## 2. Cặp version cho M5.7 (LẤY TỪ NGUỒN, không hardcode)

Điền **tại thời điểm chạy pre-check**, kèm ngày đọc nguồn:

| vai trò | nguồn | version | ngày đọc |
|---|---|---|---|
| stable hiện tại (6.18.y) | `https://www.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc` | **6.18.68** | 2026-12-16 |
| LTS-next (7.2.x) | `https://www.kernel.org/pub/linux/kernel/v7.x/sha256sums.asc` | **7.2.15** | 2026-12-16 |
| stable mới (7.3.x) | `https://www.kernel.org/pub/linux/kernel/v7.x/sha256sums.asc` | **7.3.9** | 2026-12-16 |

Series có **gate version** (D30 7.x port): `# uml_nt_version: <7` / `>=7`.
Bản 6.x: `0003`, `0010`, `0015`. Bản 7.x: `0026`, `0027`, `0028` (mirror).

Pre-check kết quả — đo bằng `tools/rotation-check.sh` + **ladder** (`tools/series_apply.py`,
rungs `git apply -C3 → -C1 → -C0 → patch --fuzz=3 → merge3` với `kernel/reference/`
pristine 864 KB), cache `/home/exedev/work/rot-cache` (cây mới mỗi lần):

| version | clean | strict | laddered | skipped(gate) | failed | verdict |
|---|---|---|---|---|---|---|
| **6.18.62** (pin) | 26 | 23 | 0 | 3 | 0 | **CLEAN** |
| **6.18.68** (longterm) | 26 | 23 | 0 | 3 | 0 | **CLEAN** |
| **7.2.15** (LTS-next) | 26 | 22 | **1** | 3 | 0 | **CLEAN** |
| **7.3.9** (stable) | 26 | 22 | **1** | 3 | 0 | **CLEAN** |

Ladder vẫn cần cho **một** patch trên 7.x:
`0002-um-Makefile-include-Makefile-os-Windows-when-CONFIG_OS_WINDOWS.patch` → **`context1(-C1)`**.

Ba port 7.x (S560, đã đo apply sạch + verifier qua):

| patch 6.x (gate `<7`) | patch 7.x (gate `>=7`) | drift mà bản 7.x xử lý |
|---|---|---|
| `0003-…-Makefile-select-os-Windows-dir` | `0026-7x-x86-um-Makefile-OS_DIR` | 7.x bỏ `mem_$(BITS).o` khỏi dòng `obj-y` |
| `0010-…-mem-brk-from-image-end` | `0027-7x-um-kernel-mem-brk-from-image-end` | 7.x dùng `PAGE_ALIGN((unsigned long) sbrk(0))` |
| `0015-…-skas-mm-context-NT-conn-lifecycle` | `0028-7x-um-skas-mm-context-NT-conn-lifecycle` | 7.x thêm turnstile decls (`mm_id.h`) + helpers (`mmu.c`) |

⇒ **M5.7 nhắm 6.18.68** (longterm, 23 strict + 3 gate-skip, không cần ladder).
7.2.x/7.3.x cũng CLEAN với 3 port + 1 rung `-C1`; trước khi promote 7.x phải chạy
đủ gate M5.5b ×2 trên base đó.

> Không chép số vào docs như sự thật: số chỉ có giá trị kèm ngày và URL đã đọc.

## 3. Nếu series không sạch trên base mới

- **Không sửa overlay.** Làm series tolerant theo D30: `-C3 → -C1 → -C0 →
  merge3` (per-file), in từng bước ladder.
- Ghi lại patch nào cần ladder nào vào commit message + ARCHITECTURE.

## 4. Chuyển base (M5.7) — bằng chứng

1. Trên **pin cũ**: gate M5.5b ×2 (đỏ/xanh như hiện tại).
2. Trên **pin mới**: rotation-check 23/23 clean → gate M5.5b ×2.
3. Promote `LINUX_VERSION`/`PIN_SHA256_DEFAULT`, cập nhật bảng §2 (ngày + URL).
4. Chỉ sau đó mới viết LXC trên base mới.

## 5. Việc không làm trong round này

- Không đổi code kernel/overlay cho rotation; chỉ thêm `tools/rotation-check.sh`,
  override `UML_NT_LINUX_VERSION` trong `kernel/fetch.sh`, và tài liệu này + D30.

## 6. Luật bằng chứng (S564): **doc nói đã merge không phải là đã merge**

Trước khi viết "X merged" vào `ARCHITECTURE.md` / `PLAN.md` / report, **hai** lệnh phải trả lời:

```
git merge-base --is-ancestor <tip-của-nhánh-được-merge> HEAD   # phải rc=0
git branch -r --contains <merge-commit>                        # phải KHÔNG rỗng
```

Lý do: S563 đã viết vào D32 "k31-chain merged (60343cf)" trong khi `60343cf` chỉ là merge nháp trong
một worktree, `d627f84` **không** là ancestor của nhánh, và ba test của k31
(`test_fmap_reuse.sh`, `test_syscall_irqs_on.sh`, `test_kheap_witness_gate.sh`) **không tồn tại**
trên nhánh. Merge thật là `9f4ab08` (vào `2d3cb29`).

Một câu trong doc không phải bằng chứng. Deliverable đúng của một "merge round" là: commit trên
origin + hai lệnh trên trả lời đúng + test của nhánh kia **có mặt và chạy được**.

### 6.1 Luật grep phủ định (S564): một gate không được đỏ vì chính nó

`NATIVE glibc gate (M5.4 c2)` đỏ **một ngày, 30+ run** vì dòng cuối là

```sh
grep -q "cannot\|error while loading" glibc.log && { echo "the glibc loader reported failure"; exit 1; }
```

và stub của chính ta in, mỗi boot bình thường:

```
[view-prot] union-xw=1 why=cannot-split covered=full va=0x60860000 len=0x200000
```

⇒ `cannot` khớp **instrument của mình**. Mọi grep khẳng định trong gate đều pass; chỉ grep phủ định sai.

Luật (áp cho **mọi** gate đọc log dùng chung — host + guest + stub):

1. grep phủ định phải khớp **cụm từ của bên thứ ba** (`error while loading shared libraries`,
   `cannot open shared object file`, `symbol lookup error`, `version 'GLIBC_x' not found`), **không**
   khớp một từ đơn có thể xuất hiện trong instrument của chính mình;
2. phải **bỏ qua các dòng `[tag]`** do mình in (`grep -v '^\['`);
3. và khi một gate đỏ >1 run, **đọc log thật** trước khi nghi kernel: câu hỏi đầu tiên là
   "gate này có thể đỏ vì chính gate không?".

### 6.2 Shellcheck của CI không phải shellcheck của máy này (S564)

- ubuntu-24.04 (runner) dùng **ShellCheck 0.9.0**; máy này có **0.11.0**.
- 0.9.0 báo `SC2015` trên `[ -n A ] && [ -n B ] && [ A -lt B ] || { FAIL }` mà 0.11.0 **không** báo
  ⇒ local "xanh" không có nghĩa CI xanh. Bảy finding như vậy chỉ CI thấy (`fc6e376`).
- Cách kiểm đúng: tải đúng bản và chạy **đúng list** của workflow:
  ```
  curl -sL -o sc090.tar.xz https://github.com/koalaman/shellcheck/releases/download/v0.9.0/shellcheck-v0.9.0.linux.x86_64.tar.xz
  tar -xJf sc090.tar.xz
  # thay `shellcheck` trong lệnh lint bằng ./shellcheck-v0.9.0/shellcheck
  ```
  Negative control đã làm: 0.9.0 trên cây chưa sửa ⇒ 7 `SC2015`, rc=1; sau khi sửa ⇒ 0, rc=0.
- Luật: **pin version của tool trong gate** — hoặc chạy đúng bản CI dùng; một lint "xanh local" không
  phải bằng chứng.

### 6.3 Một bước CI bị che là một bước chưa từng được đo (S564)

`Lint shell` **chưa từng chạy** trước `27042c8`: unit test đỏ sớm hơn ở mọi run, nên lint không bao
giờ tới lượt. Nó đỏ 7+ finding ngay khi lần đầu được chạy.

Luật: khi sửa một bước CI, **kiểm các bước sau nó** cũng chạy (đừng để một bước đỏ che ba bước xanh
giả); và khi một bước "luôn xanh", xác nhận nó **thực sự đã chạy** (có log riêng), chứ không chỉ
"không thấy đỏ".

### 6.4 Diễn đạt chính xác (S564): `01dbbf0` là "closure rule + cap", KHÔNG phải "fix death loop"

`01dbbf0` làm closure rule thấy death-loop và thêm cap 64 lần. Nó **không** sửa nguyên nhân:
nhánh stub-chết trong `skas/process.c` in rồi `continue`, không `do_exit` ⇒ cùng một cái chết được
báo lại 10.588 lần. Nguyên nhân được sửa ở **D33b** (`do_exit` trong nhánh stub-chết).

Luật: khi mô tả một commit, nói nó **làm gì** (rule/cap/fix) — không dùng "fix X" cho một thay đổi
chỉ làm X **ồn ào hơn** hoặc **rẻ hơn**.

### 6.5 Trước mỗi referee: `bash -n` mọi `run:` của workflow (S564b/D34)

Referee `50133849036` chết ở **PREP** vì một lỗi **cú pháp**: `printf '… \'echo …\' …'` — trong
single-quote của shell, `\'` **không** phải escape; nó đóng chuỗi, phase-shift phần còn lại của step
và nuốt dấu `'` mở `awk` ở dòng 133 (báo lỗi "ở dòng 134", cách chỗ sai ~50 dòng). 123 unit test
xanh, 3 workflow xanh — vì **không có gì chạy `bash -n` trên workflow**.

Luật:
1. `uml-nt/tests/test_workflow_bash_syntax.sh` là gate: trích mọi `run:` của mọi workflow qua YAML,
   tôn trọng `shell:` của step **và** `defaults.run.shell` (job/workflow); step `powershell|pwsh`
   được **skip** (bash -n trên PowerShell là báo động giả — 6 step); phần còn lại `bash -n`.
   Có **negative control**: đưa lại đúng chuỗi `\'` sai ⇒ test phải FAIL.
2. Trước khi dispatch referee: chạy gate đó (nó chạy trong CI, nhưng local rẻ hơn 40 phút runner).
3. Khi thấy lỗi cú pháp ở dòng N của một step dài: **tìm dấu quote lệch ở phía TRƯỚC N**, đừng sửa
   dòng N.

### 6.6 Đính chính công khai khi tiền đề sai (S564e)

Commit `61e82aa` nói byte ở trang chết là "libc's own bytes from offset 0x196190" và nghi
"refill/copy sai offset của libc". **Sai.** Đo lại từ rootfs: chuỗi đó là
**`libmount.so.1.1.0` @0x538b8**, và `0x60e938b8 - 0x538b8 = 0x60e40000` nằm trong VMA libc của
pid 6580 ⇒ **hai file cùng một run**, không phải libc tự lệch.

Luật: (1) một tiền đề sai phải được **đính chính văn bản** (PLAN/ARCHITECTURE), vì lần sau người
đọc sẽ tin nó; (2) khi hai giả thuyết cùng khớp số liệu, chọn cái **đo được ngay ở nguồn** (byte trong
file thật) trước cái suy luận; (3) mỗi giả thuyết phải có **một dòng log** để nó chết hoặc sống
(`[fcache-chunk]`, `[fcache-key]`, `[fcache-alias]`).
