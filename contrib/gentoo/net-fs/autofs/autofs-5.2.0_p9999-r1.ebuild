# Copyright 1999-2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v2
# 20261129 - Created by Claude (claude.ai, Anthropic) - scottfk
# 20261207 - Moved to autofs 5.2.0 (net-fs/autofs-5.2.0), dropped the c99 patch - Claude - scottfk
# 20261208 - Pin by masking net-fs/autofs::gentoo instead of a version - Claude - scottfk
# 20261209 - Moved to net-fs/autofs-5.2.0-r1: its autofs-5.2.0-fix-map.patch in PATCHES - Claude - scottfk

# net-fs/autofs-5.2.0-r1 with automount replaced by autofs-rs's (a
# strict-compatibility Rust port, built live from git).  The port has the
# lookup, parse and mount modules built in, so /usr/lib64/autofs/*.so and
# libautofs.so are not installed (see QUIRKS.md).  Everything else is
# net-fs/autofs-5.2.0-r1, built and installed as that ebuild does it: man
# pages, the init script, autofs.conf, auto.master and the sample maps.
# autofs-rs ports 5.2.0 only; keep Gentoo's builds out with a
# package.mask of net-fs/autofs::gentoo.  To go back to C, remove that
# mask, then emerge -1 =net-fs/autofs-5.2.0-r1, or from a binary package made
# with quickpkg: emerge -1K --getbinpkg=n =net-fs/autofs-5.2.0-r1 (a quickpkg is
# unsigned: with FEATURES=binpkg-request-signature, add
# FEATURES=-binpkg-request-signature for this emerge).  Then restart autofs.

EAPI=8

MY_P="autofs-5.2.0"
# autofs-rs's Cargo.lock: update together.
CRATES="libc@0.2.191"
declare -A GIT_CRATES=(
	[tirpc]="https://github.com/scottfk/rpcbind-rs;a9a5199dc95bcfc5c88c62f101cb634c5b3df5b7;rpcbind-rs-%commit%/crates/tirpc"
)
RUST_MIN_VER="1.88.0"

inherit cargo git-r3 linux-info systemd toolchain-funcs

DESCRIPTION="Kernel based automounter (autofs-rs automount)"
HOMEPAGE="https://github.com/scottfk/autofs-rs https://git.kernel.org/pub/scm/linux/storage/autofs/autofs.git"

EGIT_REPO_URI="https://github.com/scottfk/autofs-rs.git"
SRC_URI="
	https://www.kernel.org/pub/linux/daemons/autofs/v5/${MY_P}.tar.xz
	${CARGO_CRATE_URIS}
"
S="${WORKDIR}/${MY_P}"
# The autofs-rs checkout.
RS="${WORKDIR}/autofs-rs"
EGIT_CHECKOUT_DIR="${RS}"

LICENSE="GPL-2"
# Dependent crate licenses; tirpc is rpcbind-rs's (BSD).
LICENSE+=" BSD || ( Apache-2.0 MIT )"
SLOT="0"
IUSE="ldap +libtirpc mount-locking sasl selinux systemd"
# autofs-rs ports automount as built with libtirpc and without LDAP, SASL,
# mount locking or systemd.
REQUIRED_USE="libtirpc !ldap !mount-locking !sasl !systemd"
# The autofs-rs differential tests need the C build, user namespaces and a
# root test VM.
RESTRICT="test"

# The C build (for the man pages and samples) needs libnsl and libtirpc; the
# Rust automount links neither.
DEPEND="
	net-libs/libnsl:=
	net-libs/libtirpc:=
	net-libs/rpcsvc-proto
"
RDEPEND="
	>=sys-apps/util-linux-2.20
	selinux? ( sec-policy/selinux-automount )
"
BDEPEND="
	app-alternatives/lex
	virtual/pkgconfig
	app-alternatives/yacc
"

PATCHES=(
	"${FILESDIR}"/autofs-5.2.0-fix-map.patch
)

pkg_setup() {
	# This replaces cargo.eclass's pkg_setup too.
	rust_pkg_setup
	linux-info_pkg_setup

	local CONFIG_CHECK

	if kernel_is -ge 4 18; then
		CONFIG_CHECK="~AUTOFS_FS"
	else
		CONFIG_CHECK="~AUTOFS4_FS"
	fi

	check_extra_config
}

src_unpack() {
	cargo_src_unpack
	git-r3_src_unpack
}

src_prepare() {
	sed -i	-e "s:/usr/bin/kill:/bin/kill:" samples/autofs.service.in || die # bug #479492
	sed -i	-e "/^EnvironmentFile/d"        samples/autofs.service.in || die # bug #592334

	# Install samples including autofs.service
	sed -i -e "/^SUBDIRS/s/$/ samples/g" Makefile.rules || die

	default
}

src_configure() {
	# bug #483716
	tc-export AR
	# --with-confdir is for bug #361481
	# --with-mapdir is for bug #385113
	local myeconfargs=(
		--with-confdir=/etc/conf.d
		--with-mapdir=/etc/autofs
		--without-dmalloc
		$(use_with ldap openldap)
		$(use_with libtirpc)
		$(use_with sasl)
		$(use_enable mount-locking)
		$(use_with systemd systemd $(systemd_get_systemunitdir)) # bug #479492
		--without-hesiod
		--disable-ext-env
		--enable-sloppy-mount # bug #453778
		--enable-force-shutdown
		--enable-ignore-busy
		RANLIB="$(type -P $(tc-getRANLIB))" # bug #483716
	)

	CONFIG_SHELL="${BROOT}/bin/bash" econf "${myeconfargs[@]}"

	pushd "${RS}" >/dev/null || die
	cargo_src_configure
	popd >/dev/null || die
}

src_compile() {
	emake STRIP=: DONTSTRIP=1

	pushd "${RS}" >/dev/null || die
	# Not the workspace's other binaries: automount-drv and fake-nfsd are
	# test tools.
	cargo_src_compile -p automount --bin automount
	popd >/dev/null || die
}

src_install() {
	default
	rmdir "${D}"/run

	if kernel_is -lt 2 6 30; then
		# kernel patches
		docinto patches
		dodoc patches/autofs4-2.6.??{,.?{,?}}-v5-update-????????.patch
	fi
	newinitd "${FILESDIR}"/autofs5.initd autofs
	insinto etc/autofs
	newins "${FILESDIR}"/autofs5-auto.master auto.master

	# The Rust automount over the C one; its modules are built in.
	rm -r "${ED}"/usr/$(get_libdir)/autofs "${ED}"/usr/$(get_libdir)/libautofs.so || die
	exeinto /usr/sbin
	doexe "${RS}/$(cargo_target_dir)"/automount
	docinto autofs-rs
	dodoc "${RS}"/{README,QUIRKS}.md
}

pkg_postinst() {
	if kernel_is -lt 2 6 30; then
		elog "This version of autofs requires a kernel with autofs4 supporting"
		elog "protocol version 5.00. Patches for kernels older than 2.6.30 have"
		elog "been installed into"
		elog "${EROOT}/usr/share/doc/${PF}/patches."
		elog "For further instructions how to patch the kernel, please refer to"
		elog "${EROOT}/usr/share/doc/${PF}/INSTALL."
		elog
	fi
	elog "If you plan on using autofs for automounting remote NFS mounts,"
	elog "please check that both portmap (or rpcbind) and rpc.statd/lockd"
	elog "are running."
	elog
	elog "automount is now autofs-rs's. Its known differences from C are in"
	elog "${EROOT}/usr/share/doc/${PF}/autofs-rs/QUIRKS.md*."
	elog "A running automount keeps the old program until autofs is restarted"
	elog "(rc-service autofs restart)."
	elog "To go back, remove any package.mask of net-fs/autofs::gentoo and"
	elog "emerge the C release: emerge -1 =net-fs/autofs-5.2.0-r1"
	elog "(or emerge -1K --getbinpkg=n =net-fs/autofs-5.2.0-r1 from a quickpkg,"
	elog "with FEATURES=-binpkg-request-signature if binary packages must be signed),"
	elog "then restart autofs again."
}
