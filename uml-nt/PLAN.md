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
| stable hiện tại (6.18.y) | kernel.org `/pub/linux/kernel/v6.x/` (newest 6.18.y) | _điền_ | _điền_ |
| LTS-next (7.2.x) | kernel.org + kiểm EOL trên kernel.org/releases | _điền_ | _điền_ |
| stable mới (7.3.x) | kernel.org (hiện 7.3.9 tại 2026-12) | _điền_ | _điền_ |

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
