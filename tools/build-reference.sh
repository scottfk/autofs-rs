#!/bin/bash
# build-reference.sh - build upstream C automount, libautofs.so and its modules at the pinned release, for the differential tests
#
# 20261126 - Created by Claude (claude.ai, Anthropic) - scottfk
# 20261207 - Build autofs-5.2.0 as net-fs/autofs-5.2.0 does (no Gentoo patches); patch list in PATCHES - Claude - scottfk
# 20261208 - Apply the port's own LOCAL_PATCHES (upstream fixes the port carries) to a tarball or git checkout - Claude - scottfk
# 20261209 - net-fs/autofs-5.2.0-r1: its autofs-5.2.0-fix-map.patch replaces LOCAL_PATCHES; PATCHES applied idempotently from contrib/gentoo - Claude - scottfk
#
# Usage: tools/build-reference.sh [DIR]
#
# DIR defaults to ../autofs (next to this checkout), which is where the tests
# will look (override with AUTOFS_REFERENCE=/path/to/autofs). The sources are
# the release tarball named by tools/REFERENCE_TAG plus the patches in PATCHES
# below, what tools/GENTOO_EBUILD (net-fs/autofs-5.2.0-r1) builds: its one
# patch, autofs-5.2.0-fix-map.patch (upstream ae95ab89, the fix for 5.2.0's
# crash on maps without a type), read from the port's copy of the ebuild's
# files/ in contrib/gentoo (override with GENTOO_FILESDIR). The configure
# flags are the ebuild's for hydra's
# USE="-ldap +libtirpc -mount-locking -sasl -selinux -systemd".
#
# The patches are applied once, to a fresh tarball or to an existing source
# tree that lacks them; a tree that already has them is left alone.

set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
dir=${1:-$here/../autofs}
rel=$(cat "$here/tools/REFERENCE_TAG")
distdir=${DISTDIR:-/var/cache/distfiles}
tarball=$distdir/$rel.tar.xz
url=https://www.kernel.org/pub/linux/daemons/autofs/v5/$rel.tar.xz
filesdir=${GENTOO_FILESDIR:-$here/contrib/gentoo/net-fs/autofs/files}
# The ebuild's PATCHES, in order.
PATCHES=(autofs-5.2.0-fix-map.patch)

if [[ ! -f $dir/configure.ac ]]; then
	if [[ ! -f $tarball ]]; then
		tarball=$(mktemp -d)/$rel.tar.xz
		curl -fsSL -o "$tarball" "$url"
	fi
	mkdir -p "$dir"
	tar -xJf "$tarball" -C "$dir" --strip-components=1
fi
cd "$dir"
for p in "${PATCHES[@]}"; do
	if ! patch -s -p1 -R --dry-run -f < "$filesdir/$p" >/dev/null 2>&1; then
		patch -s -p1 < "$filesdir/$p"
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
