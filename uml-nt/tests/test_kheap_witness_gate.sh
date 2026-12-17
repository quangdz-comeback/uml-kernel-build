#!/usr/bin/env bash
# The default-off witness switch must cover the kernel-flat RO heap guard too.
# Referee 49841884968 logged uml_nt_witness=0, then armed the very heap page
# whose legitimate copy_to_user immediately preceded the launcher's rc=139.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/../kernel/overlay/arch/um/os-Windows/skas/stub_ctl.c"

# Preserve the established default: witnesses are off unless uml_nt_witness=1.
grep -q 'uml_nt_witness_off = 1;' "$C" \
	|| { echo "FAIL: the default-off witness policy changed"; exit 1; }

# The RO guard must not bypass that policy. In particular, an off boot must not
# leave a protection fault armed under an ordinary uaccess writeback.
grep -q 'if (kheap_owner == c && !witness_off()) {' "$C" \
	|| { echo "FAIL: kheap_sync still bypasses witness_off()"; exit 1; }
grep -q '\[kheap\] OFF: uml_nt_witness=0; no "' "$C" \
	|| { echo "FAIL: the disabled guard has no loud, specific witness"; exit 1; }
grep -q 'kernel-flat heap page is protected' "$C" \
	|| { echo "FAIL: the disabled guard does not name what it leaves unprotected"; exit 1; }

# Keep the gate on the arm itself, not merely on one of its log lines.
awk '/if \(kheap_owner == c && !witness_off\(\)\) \{/{ gated=1 }
     gated && /uml_nt_kheap_sync\(pcs, np\);/{ found=1 }
     END { exit !found }' "$C" \
	|| { echo "FAIL: kheap_sync is not inside the witness gate"; exit 1; }

echo "kheap_witness_gate: default-off boots cannot arm a hostile RO guard under uaccess"
