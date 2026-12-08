//! `modules/mount_cifs.c` (new in autofs 5.2.0): CIFS mounts through the
//! generic module, with the options tidied and a check for Kerberos options.

use std::sync::Arc;

use crate::daemon::lookup;
use crate::daemon::master::{AutofsPoint, MOUNT_FLAG_REMOUNT};
use crate::daemon::module::{self, MountMod};
use crate::libautofs::cat_path::strncmp_len;
use crate::libautofs::{defaults, log};
use crate::sys;

const MODPREFIX: &str = "mount(cifs): ";

thread_local! {
    /// Set when `mount_mount()` returns holding the map cache's read lock, as
    /// C does: the thread blocks for good at its next write lock, which comes
    /// right after `do_mount()` (see `daemon::mount::do_mount`).
    pub static CACHE_READ_LOCK_LEAKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[derive(Debug)]
pub struct MountCifs {
    generic: Option<Box<dyn MountMod>>,
}

/// `mount_init()`: the generic module, which does the mounting.
pub fn mount_init() -> Option<MountCifs> {
    let generic = module::open_mount(b"generic", Some(MODPREFIX.as_bytes()))?;
    Some(MountCifs { generic: Some(generic) })
}

/// The options as `mount_mount()` rebuilds them: empty options and blanks in
/// front of an option dropped, each option copied with the `,` (or the end)
/// after it. Also whether an option compared equal to `sec=krb5` or
/// `sec=krb5i` and whether one starts with `cruid=`.
///
/// QUIRK: an empty option (after a trailing `,`, or `, ,`) compares equal to
/// `sec=krb5` (`_strncmp()` with a length of 0), so it counts as Kerberos.
fn tidy_options(options: &[u8]) -> (Vec<u8>, bool, bool) {
    let o = crate::libautofs::cstr::c(options);
    let at = |i: usize| o.get(i).copied().unwrap_or(0);
    let mut out = Vec::new();
    let (mut krb5, mut cruid) = (false, false);
    let mut comma = 0usize;
    while at(comma) != 0 {
        while at(comma) == b',' {
            comma += 1;
        }
        while at(comma) == b' ' || at(comma) == b'\t' {
            comma += 1;
        }
        let cp = comma;
        while at(comma) != 0 && at(comma) != b',' {
            comma += 1;
        }
        // The "skip trailing white space" loop tests *comma, a ',' or NUL.
        let len = comma - cp;
        let opt = &o[cp.min(o.len())..];
        if strncmp_len(b"sec=krb5", opt, len) == 0 || strncmp_len(b"sec=krb5i", opt, len) == 0 {
            krb5 = true;
        } else if opt.starts_with(b"cruid=") {
            cruid = true;
        }
        // memcpy(opts, cp, comma - cp + 1): the option and the byte after it.
        out.extend_from_slice(&o[cp.min(o.len())..comma.min(o.len())]);
        if at(comma) == b',' {
            out.push(b',');
        }
    }
    (out, krb5, cruid)
}

impl MountMod for MountCifs {
    /// `mount_mount()`.
    fn mount(
        &mut self,
        ap: &Arc<AutofsPoint>,
        root: &[u8],
        name: &[u8],
        what: Option<&[u8]>,
        fstype: &[u8],
        options: Option<&[u8]>,
    ) -> i32 {
        let logopt = ap.logopt();
        if ap.lock().flags & MOUNT_FLAG_REMOUNT != 0 {
            return 0;
        }
        let verbose = defaults::defaults_get_mount_verbose() != 0;
        let mountlog = |m: Vec<u8>| {
            if verbose { log::log_info(logopt, &m) } else { log::log_debug(logopt, &m) }
        };
        let null = |v: Option<&[u8]>| crate::daemon::master::cstr_or_null(&v.map(|x| x.to_vec()));
        mountlog(bfmt!(
            "{}root={} name={} what={}, fstype={}, options={}",
            MODPREFIX,
            root,
            name,
            null(what),
            fstype,
            null(options)
        ));
        let mut cifsoptions: Option<Vec<u8>> = None;
        if let Some(options) = options {
            let (opts, krb5, cruid) = tidy_options(options);
            if krb5 && !cruid {
                error!(logopt, "mount_mount", "{}Kerberos option requires the cruid option", MODPREFIX);
                return 1;
            }
            if krb5 {
                // QUIRK: the test is the wrong way round. With the map entry
                // found the mount fails and C leaves the map cache read
                // locked, so the lookup hangs when it next takes the cache's
                // write lock (see QUIRKS.md for what the port doesn't
                // reproduce); without one C passes NULL to
                // cache_disable_negative() and dies.
                if lookup::lookup_source_mapent(ap, name, true).is_some() {
                    error!(logopt, "mount_mount", "{}failed to locate map entry for mount", MODPREFIX);
                    CACHE_READ_LOCK_LEAKED.with(|l| l.set(true));
                    return 1;
                }
                sys::die_by_signal(libc::SIGSEGV);
            }
            mountlog(bfmt!("{}cifs options=\"{}\"", MODPREFIX, opts));
            cifsoptions = Some(opts);
        }
        let g = self.generic.as_mut().expect("mount(cifs)'s generic module");
        g.mount(ap, root, name, what, b"cifs", cifsoptions.as_deref())
    }

    /// `mount_done()`.
    fn done(mut self: Box<Self>) -> i32 {
        match self.generic.take() {
            Some(g) => module::close_mount(g),
            None => 0,
        }
    }
}
