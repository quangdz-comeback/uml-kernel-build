# SPDX-License-Identifier: GPL-2.0
# uml-nt rootfs — minimal ext4 image for the M3.5 boot gate.
#
#   make          → staging/sbin/init (static, freestanding) + rootfs.ext4
#
# The image is populated with mke2fs -d (no root, no loop device):
# staging/ becomes the fs root, so the kernel finds /sbin/init — the
# first of the default init paths it tries for a block-device root.
# busybox + a real userspace arrive at M3.8.

CC = clang   # command-line override wins (CC ?= loses to make's builtin)
LD = ld.lld
# Guest window link base: the loader shifts ET_EXECs linked below the
# window, which breaks baked absolute pointers (init's argv array in
# .data.rel.ro held link-VA pointers — the execve argv walk faulted,
# EXEC-FAIL native). Link INSIDE the window: the image loads where its
# pointers say. All guest binaries share it — execs replace each other
# sequentially and never share the address space.
IMAGE_BASE := 0x62000000
IMG_BLOCKS ?= 4096   # 16 MiB at 4K blocks (glibc cluster: ld-linux +
		     # libc.so.6 ≈ 3 MB on top of the musl binaries)

# S4c2: busybox FROM SOURCE, not the Alpine prebuilt — the prebuilt
# links at 0x400000 and the load shift would break every baked pointer
# (the exact S4c EXEC-FAIL bug). allnoconfig + ash keeps musl off the
# raw linux/ headers it doesn't ship (console tools need linux/kd.h).
# musl's crt1.o carries a .interp section, so the binary has a
# PT_INTERP — our loader only walks PT_LOADs and ignores it; guests
# never look at it either. Build needs musl-tools (musl-gcc) + lld.
BUSYBOX_VER := 1.36.1
BUSYBOX_SHA := b8cc24c9574d809e7279c3be349795c5d5ceb6fdf19ca709f80cde50e47de314

all: rootfs.ext4

staging/sbin/init: init.c
	@mkdir -p staging/sbin
	$(CC) --target=x86_64-linux-gnu -static -nostdlib -no-pie -O1 \
		-fuse-ld=lld \
		-Wall -Wl,--image-base=$(IMAGE_BASE) -o $@ $<
	@file -b $@ | grep -q "statically linked" || \
		{ echo "init must be a static ELF" >&2; exit 1; }

# /dev must exist for devtmpfs_mount (M3.5 saw error -2 without it);
# devtmpfs then provides /dev/console for console_on_rootfs (init's
# fds 0/1/2) and the device nodes busybox needs (M3.8 S4).
staging/dev:
	@mkdir -p staging/dev

# S4: the script /sbin/init reads back through the REAL VFS
# (openat/read, M3.8 S4b gate) — and that busybox sh runs in S4c.
# The second line is the unique acceptance marker: the file CONTENT
# rides the OPENAT-READ-OK line, so the gate greps a line that has
# BUSYBOX-SHELL-OK but NOT the read marker (only busybox's own echo
# produces one).
staging/hi.sh:
	@mkdir -p staging
	printf 'echo hi\necho BUSYBOX-SHELL-OK\n' > $@

# S4c: the exec-chain proof binary — /sbin/init execve()s it through
# the guest syscall path (the STEP2-OK native gate). It then probes
# TLS/mmap (S4c2a gates) and execve()s busybox (below).
staging/bin/step2: ../guest/step2.elf
	@mkdir -p staging/bin
	cp $< $@

# M4.1: the RTT bench guest — PID 1 of the bench gate's own launcher
# run (init=/bin/bench), a tight getpid loop between kernel-recognized
# window markers (guest/bench.c). Lives in the same image so both
# gates share one rootfs artifact.
staging/bin/bench: ../guest/bench.elf
	@mkdir -p staging/bin
	cp $< $@

# M4.2: the block-wait proof — PID 1 (init=/bin/forkwait): fork makes
# a REAL child kernel task; the parent's wait4 blocks via schedule()
# until the child's do_exit wakes it.
staging/bin/forkwait: ../guest/forkwait.elf
	@mkdir -p staging/bin
	cp $< $@

# M4/S4d: the signal-fidelity proof — PID 1 (init=/bin/sigtest): a
# NULL store with magic XMM state becomes a REAL guest SIGSEGV; the
# handler verifies the frame's fpstate + skips the insn, and the
# restorer's rt_sigreturn restores GP+FP (originals back in XMM).
staging/bin/sigtest: ../guest/sigtest.elf
	@mkdir -p staging/bin
	cp $< $@

# M4 slice 4: the multi-run heap growth proof — PID 1
# (init=/bin/heaptest): brk walks 24 runs past the exec reservation;
# content must survive every re-home (fresh span + memcpy + stub view
# swap), fresh areas read zero, shrink/regrow keeps everything.
staging/bin/heaptest: ../guest/heaptest.elf
	@mkdir -p staging/bin
	cp $< $@

# M4 slice 5: the guard tripwire proof — PID 1 (init=/bin/guardtest):
# a sub-run PROT_NONE MAP_FIXED (the musl mallocng shape) materializes
# NOACCESS for real; a store faults SIGSEGV ACCERR; the handler
# unprotects via sub-run mprotect and the store replays.
staging/bin/guardtest: ../guest/guardtest.elf
	@mkdir -p staging/bin
	cp $< $@

# M4 final: the REAL sysbench cpu workload (sb_cpu.c 1:1) — PID 1
# (init=/bin/sysbench): the prime sweep to 10000 per event, 10s
# monotonic window, eps printed for the M4-done bar (>= 2100 = 1/3
# of the Linux mark).
staging/bin/sysbench: ../guest/sysbench.elf
	@mkdir -p staging/bin
	cp $< $@

# S485: busybox.net is unreachable from GitHub's runners for minutes at a time
# (curl: (28) after ~130 s, twice in a row), which reddened the whole unit job
# before a single test ran. The Launchpad source file is the SAME tarball — the
# sha256 below is what says so — so the download tries each URL and only the
# checksum decides. Bounded: a black-holed host costs 20 s to connect, not 130.
BUSYBOX_DEB_REV := 6ubuntu3
BUSYBOX_URLS := \
	https://busybox.net/downloads/busybox-$(BUSYBOX_VER).tar.bz2 \
	https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/busybox/1:$(BUSYBOX_VER)-$(BUSYBOX_DEB_REV)/busybox_$(BUSYBOX_VER).orig.tar.bz2

build/$(BUSYBOX_VER).tar.bz2:
	@mkdir -p build
	@set -e; got=0; \
	for u in $(BUSYBOX_URLS); do \
		echo "fetch $$u"; \
		if curl -fsSL --connect-timeout 20 --max-time 240 -o $@ "$$u"; then \
			got=1; break; \
		fi; \
		echo "  failed, next"; \
	done; \
	[ "$$got" -eq 1 ] || { echo "busybox: every URL failed" >&2; exit 1; }
	echo "$(BUSYBOX_SHA)  $@" | sha256sum -c

build/busybox-$(BUSYBOX_VER)/busybox: build/$(BUSYBOX_VER).tar.bz2
	tar -xjf build/$(BUSYBOX_VER).tar.bz2 -C build
	make -C build/busybox-$(BUSYBOX_VER) allnoconfig >/dev/null
	sed -i -e 's/^# CONFIG_STATIC is not set/CONFIG_STATIC=y/' \
	       -e 's/^# CONFIG_ASH is not set/CONFIG_ASH=y/' \
	       -e 's/^# CONFIG_ASH_ECHO is not set/CONFIG_ASH_ECHO=y/' \
	       -e 's/^# CONFIG_ECHO is not set/CONFIG_ECHO=y/' \
	       -e 's/^# CONFIG_UDHCPC is not set/CONFIG_UDHCPC=y/' \
	       -e 's/^# CONFIG_IFCONFIG is not set/CONFIG_IFCONFIG=y/' \
	       -e 's/^# CONFIG_ROUTE is not set/CONFIG_ROUTE=y/' \
	       -e 's/^# CONFIG_PING is not set/CONFIG_PING=y/' \
	       -e 's/^# CONFIG_WGET is not set/CONFIG_WGET=y/' \
	       -e 's|^CONFIG_EXTRA_CFLAGS=.*|CONFIG_EXTRA_CFLAGS="-I$(CURDIR)/build/filter-shim"|' \
	       -e 's/^CONFIG_EXTRA_LDFLAGS=.*/CONFIG_EXTRA_LDFLAGS="-fuse-ld=lld -static -Wl,--image-base=$(IMAGE_BASE) -Wl,--no-dynamic-linker"/' \
	       build/busybox-$(BUSYBOX_VER)/.config
	# musl ships no linux/ headers — udhcpc's <linux/filter.h> include
	# gets the repo shim (SO_ATTACH_FILTER struct defs, x86_64).
	mkdir -p build/filter-shim
	cp -r ../rootfs/filter-shim/linux build/filter-shim/
	make -C build/busybox-$(BUSYBOX_VER) -j$(shell nproc) \
		CC=musl-gcc >/dev/null

# busybox sh runs /hi.sh (the acceptance POC): argv[1] = applet name,
# the script comes back through openat/read (S4b), "hi" goes out
# through write(2) → the console hand-path.
staging/bin/busybox: build/busybox-$(BUSYBOX_VER)/busybox
	@mkdir -p staging/bin
	cp $< $@
	@file -b $@ | grep -q "statically linked" || \
		{ echo "busybox must be a static ELF" >&2; exit 1; }

# M5.4 cluster 2 (D20): the DYNAMIC busybox — same source, second
# tree, musl-gcc's default DYNAMIC link (no CONFIG_STATIC, no
# --no-dynamic-linker): PT_INTERP /lib/ld-musl-x86_64.so.1 + DT_NEEDED
# libc.so. The loader resolves libc.so against ITSELF (musl's
# one-file-both design — no file mmap on this path; the glibc census
# rides the PVE image's /bin/true locally). ECHO applet only — the
# gate's marker is busybox-dyn's own console write.
build/bb-dyn-$(BUSYBOX_VER)/busybox: build/$(BUSYBOX_VER).tar.bz2
	@mkdir -p build
	if [ ! -d build/bb-dyn-$(BUSYBOX_VER) ]; then \
		tar -xjf build/$(BUSYBOX_VER).tar.bz2 -C build; \
		mv build/busybox-$(BUSYBOX_VER) build/bb-dyn-$(BUSYBOX_VER); \
	fi
	make -C build/bb-dyn-$(BUSYBOX_VER) allnoconfig >/dev/null
	sed -i -e 's/^# CONFIG_ECHO is not set/CONFIG_ECHO=y/' \
	       -e 's|^CONFIG_EXTRA_CFLAGS=.*|CONFIG_EXTRA_CFLAGS="-I$(CURDIR)/build/filter-shim"|' \
	       -e 's/^CONFIG_EXTRA_LDFLAGS=.*/CONFIG_EXTRA_LDFLAGS="-fuse-ld=lld"/' \
	       build/bb-dyn-$(BUSYBOX_VER)/.config
	make -C build/bb-dyn-$(BUSYBOX_VER) -j$(shell nproc) \
		CC=musl-gcc >/dev/null
	@readelf -dW $@ | grep -q "NEEDED.*libc.so" || \
		{ echo "busybox-dyn must carry DT_NEEDED libc.so" >&2; exit 1; }

staging/bin/busybox-dyn: build/bb-dyn-$(BUSYBOX_VER)/busybox
	@mkdir -p staging/bin
	cp $< $@
	@file -b $@ | grep -q "statically linked" && \
		{ echo "busybox-dyn must be a DYNAMIC ELF" >&2; exit 1; } || true

# the interpreter (already staged for c1) — libc.so ships beside it:
# the loader's reserved-name path never opens it, but the file makes
# the rootfs honest (the DT_NEEDED name exists).
staging/lib/libc.so: staging/lib/ld-musl-x86_64.so.1
	@mkdir -p staging/lib
	cp /usr/lib/x86_64-linux-musl/libc.so $@

# M5.4 c2: the dynamic-lib gate's starter — PID 1 (init=/bin/dynsetup)
# execve()s the dynamic busybox onto its echo applet.
staging/bin/dynsetup: ../guest/dynsetup.elf
	@mkdir -p staging/bin
	cp $< $@

# M5.4 c3 (048 item 3): the fork/COW/recycled-run canary — PID 1
# (init=/bin/canary). Freestanding: reproduces the systemd corruption
# surfaces (fork-seed copy, parent re-protect, recycled runs) without
# systemd; markers CANARY-* decide recycled-run vs guest-logic.
staging/bin/canary: ../guest/canary.elf
	@mkdir -p staging/bin
	cp $< $@

# M5.4 c2 cluster glibc (D20 cluster 2): the REAL glibc startup —
# the build machine's own /bin/true + its loader and libc (Ubuntu
# 24.04 CI runner = glibc 2.39; this host matches). Copying the
# runner's own files keeps the hard rule intact (no image artifact;
# ~2 MB into the ext4). init=/bin/true exercises: PT_INTERP
# ld-linux (c1) → ld.so.cache mmap (file-backed, PROT_READ) → the
# ldso minimal malloc (anon) → libc.so.6 span mmap + per-segment
# MAP_FIXED refills + the D20 exec sweep → bss zero refill → TLS
# (arch_prctl, D18) → set_robust_list/prlimit64/rseq → exit_group(0)
# → "Attempted to kill init! exitcode=0x00000000".
staging/bin/true:
	@mkdir -p staging/bin
	test -f /usr/bin/true || { echo "no /usr/bin/true on the build host" >&2; exit 1; }
	cp /usr/bin/true $@

staging/lib64/ld-linux-x86-64.so.2:
	@mkdir -p staging/lib64
	test -f /lib64/ld-linux-x86-64.so.2 || { echo "no glibc loader on the build host" >&2; exit 1; }
	cp -L /lib64/ld-linux-x86-64.so.2 $@

staging/lib/x86_64-linux-gnu/libc.so.6:
	@mkdir -p staging/lib/x86_64-linux-gnu
	test -f /usr/lib/x86_64-linux-gnu/libc.so.6 || { echo "no glibc on the build host" >&2; exit 1; }
	cp /usr/lib/x86_64-linux-gnu/libc.so.6 $@

# udhcpc execs its helper script via /bin/sh — the one busybox symlink
# the net gate needs (the other applets are called through /bin/busybox
# explicitly).
staging/bin/sh: staging/bin/busybox
	ln -sf busybox $@

# M5.1c: the udhcpc helper script (busybox udhcpc convention: called
# as <script> <deconfig|bound|renew> with ip/subnet/router in env).
# bound = configure the interface + default route + the LEASE marker.
staging/etc/udhcpc.script:
	@mkdir -p staging/etc
	printf '#!/bin/sh\ncase "$$1" in\n  bound|renew)\n    /bin/busybox ifconfig $$interface $$ip netmask $${subnet:-255.255.255.0}\n    [ -n "$$router" ] && /bin/busybox route add default gw $$router dev $$interface\n    echo NET-LEASE-OK ip=$$ip gw=$$router\n    ;;\nesac\n' > $@
	chmod +x $@

# M5.1c: the net gate script — vec0 up (the vector device keeps its
# own name upstream — the howto's `iface vec0 inet dhcp`; there is no
# eth0 rename), DHCP lease through the D8 channel (vector TX + the
# D19 reader ring), then ping the NAT gateway (10.0.2.2 — vdeplug-go
# slirp parity), then /bin/nettest: the guest DOWNLOADS a file from
# the runner's HTTP server through the NAT (TCP out of the guest).
# The markers are the CI gate's evidence: they only print when the
# lease landed, the gateway answered, and the body verified.
# ping takes no -c here: the gate's busybox builds without
# FEATURE_FANCY_PING, so its ping is the minimal one-shot form —
# one echo request, 5s alarm, prints "is alive!" and exits 0.
staging/net.sh:
	@mkdir -p staging
	printf '/bin/busybox ifconfig vec0 up\n/bin/busybox udhcpc -i vec0 -n -q -s /etc/udhcpc.script\n/bin/busybox ping 10.0.2.2 && echo NET-PING-GW-OK\n/bin/nettest && echo "M5 NET OK"\n' > $@
	chmod +x $@

# M5.1d: the NAT acceptance — /bin/nettest (guest/nettest.elf): raw
# socket/connect/read through the guest inet stack → vector → D8 →
# the helper's NAT44 (10.0.2.2 = host loopback). net.sh execs it
# after the ping; NET-GET-OK is the gate's evidence. The first
# attempt (busybox wget in an ash command substitution) captured an
# empty body despite a proven transport — the shell fork/dup/pipe
# capture layer gets its own investigation; this binary is the
# acceptance.
staging/bin/nettest: ../guest/nettest.elf
	@mkdir -p staging/bin
	cp $< $@

# M5.1c: the net gate guest — PID 1 (init=/bin/netsetup) execve()s
# busybox sh onto /net.sh above.
staging/bin/netsetup: ../guest/netsetup.elf
	@mkdir -p staging/bin
	cp $< $@

# M5.4 cluster 1 (D20): the dynamic-PIE proof — ET_DYN + PT_INTERP;
# binfmt_umlnt loads the interpreter as a second image and starts it
# with the full auxv.
staging/bin/dyntest: ../guest/dyn.elf
	@mkdir -p staging/bin
	cp $< $@

# the interpreter itself — musl's libc.so IS the dynamic loader
# (one-file-both design); served at the path dyn.elf's PT_INTERP
# names. musl-tools/musl-dev provides it on the CI runner.
staging/lib/ld-musl-x86_64.so.1:
	@mkdir -p staging/lib
	test -f /usr/lib/x86_64-linux-musl/libc.so
	cp /usr/lib/x86_64-linux-musl/libc.so $@

rootfs.ext4: staging/sbin/init staging/dev staging/hi.sh \
	     staging/bin/step2 staging/bin/bench staging/bin/forkwait \
	     staging/bin/sigtest staging/bin/heaptest \
	     staging/bin/guardtest staging/bin/sysbench \
	     staging/bin/busybox staging/bin/sh \
	     staging/etc/udhcpc.script staging/net.sh \
	     staging/bin/netsetup staging/bin/dyntest \
	     staging/lib/ld-musl-x86_64.so.1 staging/bin/nettest \
	     staging/bin/busybox-dyn staging/lib/libc.so \
	     staging/bin/dynsetup \
	     staging/bin/canary \
	     staging/bin/true staging/lib64/ld-linux-x86-64.so.2 \
	     staging/lib/x86_64-linux-gnu/libc.so.6
	rm -f $@
	mke2fs -q -t ext4 -d staging -b 4096 $@ $(IMG_BLOCKS)

clean:
	rm -rf staging build rootfs.ext4

.PHONY: all clean
