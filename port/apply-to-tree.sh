#!/bin/sh
#	$NetBSD$
#
# Apply upci(4) to a NetBSD-current source tree.
#
# Usage: port/apply-to-tree.sh /path/to/netbsd/src
#
# Copies the driver sources into sys/dev/pci/, registers the driver in
# files.pci, allocates character device major 368 in conf/majors, and
# creates the amd64 UPCI kernel configuration (GENERIC + upci).
# All modifications are idempotent.

set -e

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
NETBSD_SRC="${1:?usage: $0 /path/to/netbsd/src}"

if [ ! -f "$NETBSD_SRC/build.sh" ]; then
	echo "error: $NETBSD_SRC does not look like a NetBSD src tree" >&2
	exit 1
fi

SYS="$NETBSD_SRC/sys"

echo "==> copying driver sources into sys/dev/pci"
cp "$REPO_ROOT/sys/dev/pci/upci.c"	"$SYS/dev/pci/upci.c"
cp "$REPO_ROOT/sys/dev/pci/upcivar.h"	"$SYS/dev/pci/upcivar.h"
cp "$REPO_ROOT/include/dev/pci/upci_io.h" "$SYS/dev/pci/upci_io.h"

if ! grep -q "dev/pci/upci.c" "$SYS/dev/pci/files.pci"; then
	echo "==> registering upci in dev/pci/files.pci"
	cat >> "$SYS/dev/pci/files.pci" <<'EOF'

# upci(4): userland PCI capability broker
device	upci
attach	upci at pci
file	dev/pci/upci.c		upci
EOF
else
	echo "==> files.pci already knows upci"
fi

if ! grep -q "device-major.*upci" "$SYS/conf/majors"; then
	echo "==> allocating upci char major 368 in conf/majors"
	cat >> "$SYS/conf/majors" <<'EOF'
device-major	upci	char 368		upci
EOF
else
	echo "==> conf/majors already knows upci"
fi

if [ ! -f "$SYS/arch/amd64/conf/UPCI" ]; then
	echo "==> creating amd64 UPCI kernel configuration"
	cat > "$SYS/arch/amd64/conf/UPCI" <<'EOF'
#	$NetBSD$
#
# UPCI kernel: GENERIC + upci(4) userland PCI capability broker.

include	"arch/amd64/conf/GENERIC"

upci*	at pci? dev ? function ?
EOF
else
	echo "==> UPCI kernel configuration already present"
fi

echo "==> done. Build with:"
echo "    cd $NETBSD_SRC && ./build.sh -m amd64 -U -O <objdir> kernel=UPCI"
