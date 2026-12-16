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

Pre-check kết quả (cùng ngày, `tools/rotation-check.sh`, cache
`/home/exedev/work/rot-cache`):

| version | clean | already | failed | verdict |
|---|---|---|---|---|
| **6.18.68** | 23 | 0 | 0 | **CLEAN — series apply 23/23** |
| **7.3.9** | 20 | 0 | **3** | **NOT CLEAN** — xem REPORT 558b |

Patch fail trên 7.3.9 (đo, **chưa sửa** theo D30):

| patch | file | hunk |
|---|---|---|
| `0003-x86-um-Makefile-select-os-Windows-dir.patch` | `arch/x86/um/Makefile` | 1 (FAILED at 9) |
| `0010-um-kernel-mem-brk-from-image-end.patch` | `arch/um/kernel/mem.c` | 1 (FAILED at 71) |
| `0015-um-skas-mm-context-NT-conn-lifecycle.patch` | `arch/um/include/shared/skas/mm_id.h` | 1 (FAILED at 17) + 3 (FAILED at 109) |

⇒ **M5.7 nên nhắm 6.18.68** (longterm, series sạch 23/23). 7.3.9 cần series tolerant
(ladder `-C3/-C1/-C0/merge3`) cho 3 patch trên — làm ở round riêng, có test, không
sửa overlay.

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
