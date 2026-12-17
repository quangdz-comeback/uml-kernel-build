#!/usr/bin/env bash
# S564e: the bytes at the dying VA are LIBNMOUNT's, and two candidate mechanisms
# must be measurable, not argued.
#
# 564e's arithmetic (from the rootfs, not from a guess):
#   0x60e938b8 - libmount@0x538b8 = 0x60e40000   (inside pid 6580's libc VMA)
#   0x60e93a96 - libmount@0x53a96 = 0x60e40000
#   libc@0xd38b8 is CODE (00 00 41 89 c4 …), libc@0xd3a91 is a real `syscall`;
#   the string "s/%s.XXXXXX" does NOT exist in libc at all.
#
# The two mechanisms, each with its own line (capped):
#   [fcache-chunk] pid= ino= fsize= ro_runs= ro_bytes= nchunks= /  chunk[k] run= nruns= clen=
#   [fcache-key] hit ino= fsize= sb= ro_runs= pid=
#   [fcache-alias] pid= fills run=0x… off=0x… but that run is fcache chunk k of ino=…
#
# And the numeric fact that rules one of them OUT: ro_runs*64K <= fsize for all
# three libraries (measured below from the real .bin files when present).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="$HERE/../kernel/overlay/arch/um/os-Windows/skas/syscall.c"
fails=0

grep -q '\[fcache-chunk\] pid=%d ino=%lu fsize=%llu' "$S" \
	|| { echo "FAIL: no [fcache-chunk]"; fails=$((fails+1)); }
grep -q 'ro_bytes=0x%llx nchunks=%u' "$S" \
	|| { echo "FAIL: the chunk line does not carry ro_bytes"; fails=$((fails+1)); }
grep -q '\[fcache-key\] hit ino=%lu fsize=%llu' "$S" \
	|| { echo "FAIL: no [fcache-key] hit line"; fails=$((fails+1)); }
grep -q '\[fcache-alias\] pid=%d' "$S" \
	|| { echo "FAIL: no [fcache-alias] cross-file witness"; fails=$((fails+1)); }
grep -q 'two files one run' "$S" \
	|| { echo "FAIL: the alias line does not state the finding"; fails=$((fails+1)); }
# every new line is on a budget
grep -q 'if (hit_n++ < 16)' "$S" || { echo "FAIL: [fcache-key] unbounded"; fails=$((fails+1)); }
grep -q 'if (chunk_n++ < 16)' "$S" || { echo "FAIL: [fcache-chunk] unbounded"; fails=$((fails+1)); }
grep -q 'if (alias_n++ < 16)' "$S" || { echo "FAIL: [fcache-alias] unbounded"; fails=$((fails+1)); }

# numeric check on the real libraries: ro_runs*64K must not exceed fsize
W="/home/exedev/work"
if [ -f "$W/libc_img.bin" ] && [ -f "$W/libmount.bin" ] && [ -f "$W/libblkid.bin" ]; then
	python3 - "$W" <<'PY' || fails=$((fails+1))
import struct, sys
W = sys.argv[1]
RUN = 65536
bad = 0
for name, want_ro in (("libc_img.bin", 28), ("libmount.bin", 6), ("libblkid.bin", 5)):
    d = open(f"{W}/{name}", "rb").read()
    phoff, = struct.unpack_from("<Q", d, 0x20)
    entsz, n = struct.unpack_from("<HH", d, 0x36)
    loads = []
    for i in range(n):
        t, f, o, va, pa, fs, ms, al = struct.unpack_from("<IIQQQQQQ", d, phoff + i * entsz)
        if t == 1:
            loads.append((f, va, fs))
    min_rw = min([va for f, va, fs in loads if f & 2] or [len(d)])
    ro_runs = min(min_rw // RUN, ((len(d) + RUN - 1) // RUN) * RUN // RUN)
    ok = ro_runs == want_ro and ro_runs * RUN <= len(d)
    print(f"{'ok  ' if ok else 'FAIL'} {name}: fsize={len(d)} ro_runs={ro_runs} "
          f"ro_bytes=0x{ro_runs * RUN:x} <= fsize")
    bad += 0 if ok else 1
sys.exit(1 if bad else 0)
PY
else
	echo "skip  numeric check (the extracted .bin files are not on this host)"
fi

echo "fcache_witness: $([ "$fails" = 0 ] && echo 'all ok' || echo FAIL)"
[ "$fails" = 0 ]
