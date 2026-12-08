#!/bin/bash
# build-reference.sh - build upstream C automount, libautofs.so and its modules at the pinned release, for the differential tests
#
# 20261126 - Created by Claude (claude.ai, Anthropic) - scottfk
# 20261207 - Build autofs-5.2.0 as net-fs/autofs-5.2.0 does (no Gentoo patches); patch list in PATCHES - Claude - scottfk
# 20261208 - Apply the port's own LOCAL_PATCHES (upstream fixes the port carries) to a tarball or git checkout - Claude - scottfk
#
# Usage: tools/build-reference.sh [DIR]
#
# DIR defaults to ../autofs (next to this checkout), which is where the tests
# will look (override with AUTOFS_REFERENCE=/path/to/autofs). The sources are
# the release tarball named by tools/REFERENCE_TAG plus the patches in PATCHES
# below, what tools/GENTOO_EBUILD (net-fs/autofs-5.2.0) builds: 5.2.0 has no
# Gentoo patches (5.1.9-r2's autofs-5.1.9-c99.patch went upstream). The
# configure flags are the ebuild's for hydra's
# USE="-ldap +libtirpc -mount-locking -sasl -selinux -systemd".
#
# LOCAL_PATCHES (in tools/patches) are upstream fixes the port carries on top
# of the Gentoo build (see QUIRKS.md, "Where the port differs"); the reference
# gets them too, so the tests compare like with like. They're applied once,
# to a fresh tarball or to an existing source tree that lacks them.

set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
dir=${1:-$here/../autofs}
rel=$(cat "$here/tools/REFERENCE_TAG")
distdir=${DISTDIR:-/var/cache/distfiles}
tarball=$distdir/$rel.tar.xz
url=https://www.kernel.org/pub/linux/daemons/autofs/v5/$rel.tar.xz
filesdir=${GENTOO_FILESDIR:-/var/db/repos/gentoo/net-fs/autofs/files}
# The ebuild's PATCHES, in order (none for net-fs/autofs-5.2.0).
PATCHES=()
# The port's own: the fix for 5.2.0's NULL map type crash (upstream ae95ab89).
LOCAL_PATCHES=(autofs-5.2.0-fix-map-type-check.patch)

if [[ ! -f $dir/configure.ac ]]; then
	if [[ ! -f $tarball ]]; then
		tarball=$(mktemp -d)/$rel.tar.xz
		curl -fsSL -o "$tarball" "$url"
	fi
	mkdir -p "$dir"
	tar -xJf "$tarball" -C "$dir" --strip-components=1
	for p in "${PATCHES[@]}"; do
		patch -d "$dir" -p1 < "$filesdir/$p"
	done
fi
cd "$dir"
for p in "${LOCAL_PATCHES[@]}"; do
	if ! patch -s -p1 -R --dry-run -f < "$here/tools/patches/$p" >/dev/null 2>&1; then
		patch -s -p1 < "$here/tools/patches/$p"
	fi
done
if [[ ! -f Makefile.conf ]]; then
	# As the ebuild does (tc-export AR, RANLIB, CONFIG_SHELL).
	CONFIG_SHELL=/bin/bash \
	AR=${AR:-ar} RANLIB=$(type -P "${RANLIB:-ranlib}") \
	CFLAGS="${CFLAGS:--O3 -pipe -march=native}" \
	LDFLAGS="${LDFLAGS:--Wl,-O1 -Wl,--as-needed -Wl,-z,pack-relative-relocs}" \
	/bin/bash ./configure -q --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
		--libdir=/usr/lib64 \
		--with-confdir=/etc/conf.d --with-mapdir=/etc/autofs \
		--without-dmalloc --without-openldap --with-libtirpc \
		--without-sasl --disable-mount-locking --without-systemd \
		--without-hesiod --disable-ext-env --enable-sloppy-mount \
		--enable-force-shutdown --enable-ignore-busy
fi
make -s STRIP=: DONTSTRIP=1 -j"$(nproc)"
echo "reference: $dir (daemon/automount lib/libautofs.so modules/*.so)"
