//! `daemon/module.c`: opening the lookup, parse and mount modules.
//!
//! The modules are built in. A name that upstream's build has a module for
//! (`lookup_file.so` and so on, and the compatibility symlinks `lookup_files.so`,
//! `lookup_nis.so`, `mount_nfs4.so`, `mount_ext3.so`, `mount_ext4.so`) opens it;
//! any other name fails as `dlopen()` fails for a missing file, with the same
//! message. `lookup_nisplus.so` is built but can't be loaded on hydra (libnsl 2
//! has no NIS+ functions), so `nisplus` fails with that `dlopen()` message.
//!
//! What `dlopen()` costs is kept too: a module that isn't loaded (or is, but
//! not by this name) takes a descriptor for a moment, so with none left the
//! open fails with `dlopen()`'s message, and `close_*()` unloads it again as
//! `dlclose()` does (see [`dl_open`]).

use std::sync::Arc;

use crate::daemon::master::{AutofsPoint, MapSource, Master};
use crate::libautofs::args::Argv;
use crate::libautofs::cstr;
use crate::libautofs::defaults::AUTOFS_LIB_DIR;
use crate::libautofs::nsswitch::NSS_STATUS_SUCCESS;
use crate::libautofs::nsswitch::NSS_STATUS_UNKNOWN;
use crate::modules;

/// A lookup module's entry points (`lookup_init()` is its constructor).
///
/// As in C, one context serves every caller at once: mount threads looking
/// up keys in the same map, and lookups nested in another (reconnecting to an
/// offset re-reads its map entry). So the methods take `&self`, and what a
/// module changes sits behind locks held only briefly.
pub trait LookupMod: Send + Sync + std::fmt::Debug {
    fn reinit(&self, mapfmt: Option<&[u8]>, argv: &Argv) -> i32;
    fn read_master(&self, master: &Arc<Master>, age: i64) -> i32;
    fn read_map(&self, ap: &Arc<AutofsPoint>, map: &Arc<MapSource>, age: i64) -> i32;
    /// `lookup_mount()`.
    fn mount(&self, _ap: &Arc<AutofsPoint>, _map: &Arc<MapSource>, name: &[u8]) -> i32 {
        panic!("lookup_mount for {} isn't ported yet", String::from_utf8_lossy(name));
    }
    fn done(&self) -> i32;
}

/// An open lookup module.
pub type Lookup = Arc<dyn LookupMod>;
/// An open parse module.
pub type Parse = Arc<dyn ParseMod>;

/// A parse module's entry points (shared, as lookup modules are).
pub trait ParseMod: Send + Sync + std::fmt::Debug {
    fn reinit(&self, argv: &Argv) -> i32;
    /// The sun parser's macro table (`pctxt->subst`), for program maps.
    fn subst(&self) -> Option<crate::libautofs::macros::Table> {
        None
    }
    /// `parse_mount()`.
    fn mount(&self, _ap: &Arc<AutofsPoint>, _map: &Arc<MapSource>, _name: &[u8], _mapent: Option<&[u8]>) -> i32 {
        panic!("parse_mount isn't ported yet for this format (phase 2)");
    }
    fn done(&self) -> i32;
}

/// A mount module's entry points.
pub trait MountMod: Send + std::fmt::Debug {
    /// `mount_mount()`.
    fn mount(
        &mut self,
        _ap: &Arc<AutofsPoint>,
        _root: &[u8],
        _name: &[u8],
        _what: Option<&[u8]>,
        _fstype: &[u8],
        _options: Option<&[u8]>,
    ) -> i32 {
        panic!("mount_mount isn't ported yet (phases 3-5)");
    }
    fn done(self: Box<Self>) -> i32;
}

/// The test driver's switch: open recording mount modules instead of the real
/// ones (`automount-drv`; the C driver gets the same from fake `.so` files).
pub static FAKE_MOUNTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A recording mount module: logs what it's asked to do and succeeds.
#[derive(Debug)]
pub struct FakeMount {
    name: Vec<u8>,
}

fn fake_log(s: &[u8]) {
    let mut m = s.to_vec();
    m.push(b'\n');
    crate::sys::write_stderr(&m);
}

impl MountMod for FakeMount {
    fn mount(
        &mut self,
        _ap: &Arc<AutofsPoint>,
        root: &[u8],
        name: &[u8],
        what: Option<&[u8]>,
        fstype: &[u8],
        options: Option<&[u8]>,
    ) -> i32 {
        use crate::daemon::master::cstr_or_null;
        fake_log(&bfmt!(
            "fake mount({}): root={} name={} what={} fstype={} options={}",
            self.name,
            root,
            name,
            cstr_or_null(&what.map(|w| w.to_vec())),
            fstype,
            cstr_or_null(&options.map(|o| o.to_vec()))
        ));
        0
    }

    fn done(self: Box<Self>) -> i32 {
        fake_log(&bfmt!("fake mount({}): done", self.name));
        0
    }
}

/// The mount modules upstream's build has (`mount_*.so`, with the symlinks).
const MOUNT_MODULES: [&[u8]; 11] =
    [b"nfs", b"nfs4", b"bind", b"generic", b"autofs", b"ext2", b"ext3", b"ext4", b"afs", b"changer", b"cifs"];

/// The ones the test drivers replace with recorders (`mount_cifs` stays real,
/// over the recording generic module).
const FAKED_MOUNT_MODULES: [&[u8]; 10] =
    [b"nfs", b"nfs4", b"bind", b"generic", b"autofs", b"ext2", b"ext3", b"ext4", b"afs", b"changer"];

/// The file a mount module name opens (the compatibility names are symlinks).
fn mount_file_name(name: &[u8]) -> &[u8] {
    match name {
        b"nfs4" => b"nfs",
        b"ext3" | b"ext4" => b"ext2",
        n => n,
    }
}

/// `dlerror()` for a module file that can't be opened (`errno` `e`).
fn dlerror_open(kind: &str, name: &[u8], e: i32) -> Vec<u8> {
    bfmt!("{}/{}_{}.so: cannot open shared object file: {}", AUTOFS_LIB_DIR, kind, name, crate::sys::strerror(e))
}

/// `dlerror()` for a module file that doesn't exist. Opening it still takes a
/// descriptor, so with none left that is the error.
fn dlerror_missing(kind: &str, name: &[u8]) -> Vec<u8> {
    dlerror_open(kind, name, fd_probe().err().unwrap_or(libc::ENOENT))
}

/// Whether a descriptor can be had: `Err(EMFILE)` (or `ENFILE`) when not.
fn fd_probe() -> Result<(), i32> {
    let fd = crate::sys::open_flags(b"/", libc::O_RDONLY | libc::O_DIRECTORY);
    if fd < 0 {
        let e = crate::sys::errno();
        return if e == libc::EMFILE || e == libc::ENFILE { Err(e) } else { Ok(()) };
    }
    crate::sys::close(fd);
    Ok(())
}

/// The module files `dlopen()` has loaded (`mount_nfs` and so on): how many
/// opens hold each, and the names it has been opened by.
static LOADED: std::sync::Mutex<std::collections::BTreeMap<Vec<u8>, Loaded>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// A loaded file's open count and names.
type Loaded = (usize, Vec<Vec<u8>>);

/// `dlopen()` of `kind_name.so`, which is the file `kind_file.so`: glibc finds
/// a loaded object by a name it was opened by without opening anything;
/// otherwise it opens the file (a descriptor, closed again, also when the
/// file turns out to be loaded under another name, which it then also goes
/// by). `Err(errno)` when no descriptor is left.
fn dl_open(kind: &str, name: &[u8], file: &[u8]) -> Result<Vec<u8>, i32> {
    let key = bfmt!("{}_{}", kind, file);
    let nm = bfmt!("{}_{}", kind, name);
    let mut loaded = LOADED.lock().unwrap_or_else(|e| e.into_inner());
    let known = loaded.get(&key).is_some_and(|(_, names)| names.contains(&nm));
    if !known {
        fd_probe()?;
    }
    let e = loaded.entry(key.clone()).or_default();
    e.0 += 1;
    if !known {
        e.1.push(nm);
    }
    Ok(key)
}

/// `dlclose()`: the last close unloads the file.
fn dl_close(key: &[u8]) {
    let mut loaded = LOADED.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(e) = loaded.get_mut(key) {
        e.0 -= 1;
        if e.0 == 0 {
            loaded.remove(key);
        }
    }
}

/// An opened lookup module, holding its file loaded.
#[derive(Debug)]
struct DlLookup {
    key: Vec<u8>,
    inner: Box<dyn LookupMod>,
}

impl LookupMod for DlLookup {
    fn reinit(&self, mapfmt: Option<&[u8]>, argv: &Argv) -> i32 {
        self.inner.reinit(mapfmt, argv)
    }
    fn read_master(&self, master: &Arc<Master>, age: i64) -> i32 {
        self.inner.read_master(master, age)
    }
    fn read_map(&self, ap: &Arc<AutofsPoint>, map: &Arc<MapSource>, age: i64) -> i32 {
        self.inner.read_map(ap, map, age)
    }
    fn mount(&self, ap: &Arc<AutofsPoint>, map: &Arc<MapSource>, name: &[u8]) -> i32 {
        self.inner.mount(ap, map, name)
    }
    fn done(&self) -> i32 {
        let r = self.inner.done();
        dl_close(&self.key);
        r
    }
}

/// An opened parse module, holding its file loaded.
#[derive(Debug)]
struct DlParse {
    key: Vec<u8>,
    inner: Box<dyn ParseMod>,
}

impl ParseMod for DlParse {
    fn reinit(&self, argv: &Argv) -> i32 {
        self.inner.reinit(argv)
    }
    fn subst(&self) -> Option<crate::libautofs::macros::Table> {
        self.inner.subst()
    }
    fn mount(&self, ap: &Arc<AutofsPoint>, map: &Arc<MapSource>, name: &[u8], mapent: Option<&[u8]>) -> i32 {
        self.inner.mount(ap, map, name, mapent)
    }
    fn done(&self) -> i32 {
        let r = self.inner.done();
        dl_close(&self.key);
        r
    }
}

/// An opened mount module, holding its file loaded.
#[derive(Debug)]
struct DlMount {
    key: Vec<u8>,
    inner: Box<dyn MountMod>,
}

impl MountMod for DlMount {
    fn mount(
        &mut self,
        ap: &Arc<AutofsPoint>,
        root: &[u8],
        name: &[u8],
        what: Option<&[u8]>,
        fstype: &[u8],
        options: Option<&[u8]>,
    ) -> i32 {
        self.inner.mount(ap, root, name, what, fstype, options)
    }
    fn done(self: Box<Self>) -> i32 {
        let r = self.inner.done();
        dl_close(&self.key);
        r
    }
}

/// The module file name `name` would open, if upstream's build has it.
fn lookup_name(name: &[u8]) -> Option<&'static str> {
    Some(match cstr::c(name) {
        b"file" | b"files" => "file",
        b"program" => "program",
        b"dir" => "dir",
        b"yp" | b"nis" => "yp",
        b"hosts" => "hosts",
        b"multi" => "multi",
        b"userhome" => "userhome",
        _ => return None,
    })
}

/// `open_lookup()`: `Ok(module)` or `Err(NSS_STATUS_UNKNOWN)`.
pub fn open_lookup(name: &[u8], err_prefix: Option<&[u8]>, mapfmt: Option<&[u8]>, argv: &Argv) -> Result<Lookup, i32> {
    if cstr::eq(name, b"nisplus") {
        if let Err(e) = fd_probe() {
            if let Some(p) = err_prefix {
                logerr!(
                    "open_lookup",
                    "68",
                    "{}cannot open lookup module nisplus ({})",
                    p,
                    dlerror_open("lookup", name, e)
                );
            }
            return Err(NSS_STATUS_UNKNOWN);
        }
        if let Some(p) = err_prefix {
            logerr!(
                "open_lookup",
                "68",
                "{}cannot open lookup module nisplus ({}/lookup_nisplus.so: undefined symbol: nis_list)",
                p,
                AUTOFS_LIB_DIR
            );
        }
        return Err(NSS_STATUS_UNKNOWN);
    }
    let which = match lookup_name(name) {
        Some(w) => w,
        None => {
            if let Some(p) = err_prefix {
                logerr!(
                    "open_lookup",
                    "68",
                    "{}cannot open lookup module {} ({})",
                    p,
                    name,
                    dlerror_missing("lookup", name)
                );
            }
            return Err(NSS_STATUS_UNKNOWN);
        }
    };
    let key = match dl_open("lookup", cstr::c(name), which.as_bytes()) {
        Ok(k) => k,
        Err(e) => {
            if let Some(p) = err_prefix {
                logerr!(
                    "open_lookup",
                    "68",
                    "{}cannot open lookup module {} ({})",
                    p,
                    name,
                    dlerror_open("lookup", name, e)
                );
            }
            return Err(NSS_STATUS_UNKNOWN);
        }
    };
    let m: Option<Box<dyn LookupMod>> = match which {
        "file" => modules::lookup_file::lookup_init(mapfmt, argv).map(|m| Box::new(m) as Box<dyn LookupMod>),
        "dir" => modules::lookup_dir::lookup_init(mapfmt, argv).map(|m| Box::new(m) as Box<dyn LookupMod>),
        "program" => modules::lookup_program::lookup_init(mapfmt, argv).map(|m| Box::new(m) as Box<dyn LookupMod>),
        "yp" => modules::lookup_yp::lookup_init(mapfmt, argv).map(|m| Box::new(m) as Box<dyn LookupMod>),
        "hosts" => modules::lookup_hosts::lookup_init(mapfmt, argv).map(|m| Box::new(m) as Box<dyn LookupMod>),
        "userhome" => modules::lookup_userhome::lookup_init(mapfmt, argv).map(|m| Box::new(m) as Box<dyn LookupMod>),
        "multi" => modules::lookup_multi::lookup_init(mapfmt, argv).map(|m| Box::new(m) as Box<dyn LookupMod>),
        other => unreachable!("lookup module {other} has no port"),
    };
    match m {
        Some(inner) => Ok(Arc::new(DlLookup { key, inner })),
        None => {
            // A failed init is closed again.
            dl_close(&key);
            Err(NSS_STATUS_UNKNOWN)
        }
    }
}

/// `close_lookup()`.
pub fn close_lookup(m: Lookup) -> i32 {
    m.done()
}

/// `open_parse()`.
pub fn open_parse(name: &[u8], err_prefix: Option<&[u8]>, argv: &Argv) -> Option<Parse> {
    let n = cstr::c(name);
    if n == b"sun" || n == b"amd" {
        let key = match dl_open("parse", n, n) {
            Ok(k) => k,
            Err(e) => {
                if let Some(p) = err_prefix {
                    logerr!(
                        "open_parse",
                        "169",
                        "{}cannot open parse module {} ({})",
                        p,
                        name,
                        dlerror_open("parse", name, e)
                    );
                }
                return None;
            }
        };
        let m = match n {
            b"sun" => modules::parse_sun::parse_init(argv).map(|m| Box::new(m) as Box<dyn ParseMod>),
            _ => modules::parse_amd::parse_init(argv).map(|m| Box::new(m) as Box<dyn ParseMod>),
        };
        return match m {
            Some(inner) => Some(Arc::new(DlParse { key, inner })),
            None => {
                dl_close(&key);
                None
            }
        };
    }
    if let Some(p) = err_prefix {
        logerr!("open_parse", "169", "{}cannot open parse module {} ({})", p, name, dlerror_missing("parse", name));
    }
    None
}

/// `reinit_parse()`.
pub fn reinit_parse(m: &dyn ParseMod, name: &[u8], err_prefix: Option<&[u8]>, argv: &Argv) -> i32 {
    if m.reinit(argv) != 0 {
        if let Some(p) = err_prefix {
            logerr!("reinit_parse", "211", "{}could not reinit parse module {}", p, name);
        }
        return 1;
    }
    0
}

/// `close_parse()`.
pub fn close_parse(m: Parse) -> i32 {
    m.done()
}

/// `open_mount()`.
pub fn open_mount(name: &[u8], err_prefix: Option<&[u8]>) -> Option<Box<dyn MountMod>> {
    if FAKE_MOUNTS.load(std::sync::atomic::Ordering::Relaxed) && FAKED_MOUNT_MODULES.contains(&cstr::c(name)) {
        let n = mount_file_name(cstr::c(name));
        fake_log(&bfmt!("fake mount({}): init", n));
        return Some(Box::new(FakeMount { name: n.to_vec() }));
    }
    let n = cstr::c(name);
    if MOUNT_MODULES.contains(&n) {
        let key = match dl_open("mount", n, mount_file_name(n)) {
            Ok(k) => k,
            Err(e) => {
                if let Some(p) = err_prefix {
                    logerr!(
                        "open_mount",
                        "258",
                        "{}cannot open mount module {} ({})",
                        p,
                        name,
                        dlerror_open("mount", name, e)
                    );
                }
                return None;
            }
        };
        let m = match n {
            b"nfs" | b"nfs4" => modules::mount_nfs::mount_init().map(|m| Box::new(m) as Box<dyn MountMod>),
            b"bind" => modules::mount_bind::mount_init().map(|m| Box::new(m) as Box<dyn MountMod>),
            b"generic" => modules::mount_generic::mount_init().map(|m| Box::new(m) as Box<dyn MountMod>),
            b"autofs" => modules::mount_autofs::mount_init().map(|m| Box::new(m) as Box<dyn MountMod>),
            b"ext2" | b"ext3" | b"ext4" => modules::mount_ext2::mount_init().map(|m| Box::new(m) as Box<dyn MountMod>),
            b"afs" => modules::mount_afs::mount_init().map(|m| Box::new(m) as Box<dyn MountMod>),
            b"cifs" => modules::mount_cifs::mount_init().map(|m| Box::new(m) as Box<dyn MountMod>),
            _ => modules::mount_changer::mount_init().map(|m| Box::new(m) as Box<dyn MountMod>),
        };
        return match m {
            Some(inner) => Some(Box::new(DlMount { key, inner })),
            None => {
                dl_close(&key);
                None
            }
        };
    }
    if let Some(p) = err_prefix {
        logerr!("open_mount", "258", "{}cannot open mount module {} ({})", p, name, dlerror_missing("mount", name));
    }
    None
}

/// `close_mount()`.
pub fn close_mount(m: Box<dyn MountMod>) -> i32 {
    m.done()
}

pub const _OK: i32 = NSS_STATUS_SUCCESS;
