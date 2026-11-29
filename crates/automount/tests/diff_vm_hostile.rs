//! Differential tests: hostile input on the root test VM (`make vmcheck`):
//! hostile RPC answers (`MOUNTPROC_EXPORT` export lists, NIS, pings and
//! rpcbind), keys from processes walking into mount points, requests racing
//! with expiry and shutdown, and resource exhaustion. See `tests/common/vm.rs`.

mod common;

use common::vm::{VmCase, check_vm};

/// An XDR message under construction.
#[derive(Default, Clone)]
struct X(Vec<u8>);

impl X {
    fn u(mut self, v: u32) -> X {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    fn s(mut self, b: &[u8]) -> X {
        self = self.u(b.len() as u32);
        self.0.extend_from_slice(b);
        self.0.resize(self.0.len() + (4 - b.len() % 4) % 4, 0);
        self
    }

    fn raw(mut self, b: &[u8]) -> X {
        self.0.extend_from_slice(b);
        self
    }

    fn cut(mut self, n: usize) -> X {
        self.0.truncate(n);
        self
    }
}

/// A reply header: `XIDX` (fake-nfsd puts the call's xid there), REPLY,
/// MSG_ACCEPTED, a null verifier and `stat`.
fn accepted(stat: u32) -> X {
    X::default().raw(b"XIDX").u(1).u(0).u(0).u(0).u(stat)
}

/// An export list of (dir, groups).
fn exports(list: &[(&[u8], &[&[u8]])]) -> X {
    let mut x = accepted(0);
    for (dir, groups) in list {
        x = x.u(1).s(dir);
        for g in *groups {
            x = x.u(1).s(g);
        }
        x = x.u(0);
    }
    x.u(0)
}

/// `/etc/hosts` with `name` for each `10.77.0.ADDR` in `hosts`.
fn hosts_file(hosts: &[(u8, &str)]) -> String {
    let mut h = String::from("127.0.0.1 localhost\n10.77.0.2 s2\n");
    for (a, n) in hosts {
        h.push_str(&format!("10.77.0.{a} {n}\n"));
    }
    h
}

/// The hostile export lists: (name, TCP answer, UDP answer or None for no
/// UDP service).
fn export_variants() -> Vec<(&'static str, X, Option<X>)> {
    let ok = exports(&[(b"/ok", &[])]);
    let mut v: Vec<(&'static str, X, Option<X>)> = Vec::new();
    let long = |n: usize| -> Vec<u8> {
        let mut d = b"/".to_vec();
        d.extend(std::iter::repeat_n(b'd', n - 1));
        d
    };
    v.push(("trunc", exports(&[(b"/abcdef", &[b"grp"])]).cut(40), None));
    v.push(("dir1024", exports(&[(&long(1024), &[]), (b"/after", &[])]), None));
    v.push(("dir1025", exports(&[(&long(1025), &[]), (b"/after", &[])]), None));
    v.push(("grp255", exports(&[(b"/g", &[&[b'g'; 255]])]), None));
    v.push(("grp256", exports(&[(b"/g", &[&[b'g'; 256]])]), None));
    let many: Vec<Vec<u8>> = (0..3000).map(|i| format!("/e{i}").into_bytes()).collect();
    let many_l: Vec<(&[u8], &[&[u8]])> = many.iter().map(|d| (d.as_slice(), &[][..])).collect();
    // Over UDP the list doesn't fit the client's buffer; TCP brings it.
    v.push(("many", exports(&many_l), Some(exports(&many_l))));
    v.push((
        "odd",
        exports(&[
            (b"", &[]),
            (b"relative", &[]),
            (b"/a b", &[]),
            (b"/../..", &[]),
            (b"/x//y", &[]),
            (b"/", &[]),
            (b"/t/", &[]),
            (b"/n\nl", &[]),
            (b"/$(id)", &[]),
            (b"/\xff", &[]),
        ]),
        None,
    ));
    v.push(("dups", exports(&[(b"/", &[]), (b"/", &[]), (b"/a", &[]), (b"/a/b", &[]), (b"/a", &[])]), None));
    v.push(("nul", exports(&[(b"/a\0b", &[]), (b"/c", &[])]), None));
    v.push(("boolish", accepted(0).u(7).s(b"/b").u(0).u(0), None));
    v.push(("hugelen", accepted(0).u(1).u(0xffff_fff0).raw(b"/xyz"), None));
    v.push(("empty", accepted(0), None));
    v.push(("noaccept", X::default().raw(b"XIDX").u(1).u(0).u(0).u(0), None));
    for (n, st) in
        [("progunavail", 1u32), ("mismatch", 2), ("procunavail", 3), ("garbageargs", 4), ("syserr", 5), ("stat9", 9)]
    {
        let mut x = accepted(st);
        if st == 2 {
            x = x.u(3).u(1);
        }
        v.push((n, x, None));
    }
    v.push(("denied", X::default().raw(b"XIDX").u(1).u(1).u(0).u(2).u(2), None));
    v.push(("autherr", X::default().raw(b"XIDX").u(1).u(1).u(1).u(1), None));
    v.push(("call", X::default().raw(b"XIDX").u(0).u(2).u(100005).u(3).u(5), None));
    v.push(("badverf", X::default().raw(b"XIDX").u(1).u(0).u(1).u(500).raw(&[0; 8]).u(0).u(0), None));
    // A TCP-only server that answers the UDP lookup it doesn't serve with
    // garbage, then answers TCP properly.
    v.push(("udpjunk", ok, Some(X::default().raw(b"XIDXjunk"))));
    v
}

/// -hosts against hostile mount daemons, one host per variant (10.77.0.20
/// up), each looked up in turn.
#[test]
#[ignore = "needs the root test VM (make vmcheck)"]
fn vm_hostile_exports() {
    let mut net = String::from("10.77.0.2 tcp 3\n");
    let mut hosts = Vec::new();
    let mut case = VmCase::new("vh_exports", "/net -hosts\n").conf("[ autofs ]\nbrowse_mode = no\n").unordered_log();
    let mut steps = String::from("ready 'mounted indirect on /net'\n");
    for (i, (name, tcp, udp)) in export_variants().iter().enumerate() {
        let a = 20 + i as u8;
        let host = format!("x{name}");
        hosts.push((a, host.clone()));
        case = case.file(&format!("raw/{name}.tcp"), &tcp.0);
        net.push_str(&format!("10.77.0.{a} tcp 3 raw=mount.5=raw/{name}.tcp\n"));
        if let Some(u) = udp {
            case = case.file(&format!("raw/{name}.udp"), &u.0);
            net.push_str(&format!("10.77.0.{a} udp 3 raw=mount.5=raw/{name}.udp\n"));
        }
        steps.push_str(&format!("trig /net/{host}; note \"$(ls /net/{host} 2>&1 | head -5 | tr '\\n' ' ')\"\n"));
    }
    steps.push_str("quiet 0.5\nsnap\nstopd\n");
    let h: Vec<(u8, &str)> = hosts.iter().map(|(a, n)| (*a, n.as_str())).collect();
    check_vm(case.net(&net).etc("hosts", &hosts_file(&h)).steps(&steps));
}

// ---- NIS ----

const YPMAP: &[u8] = b"a :/etc/autofs\nb s2:/b\n";

/// A NIS case: `/y` from `auto.y` (browsable, so `yp_all()` reads it), with
/// ypserv's `YPPROC_MATCH` (UDP) and `YPPROC_ALL` (TCP) answers and
/// ypbind's `YPBINDPROC_DOMAIN` answer overridden where given.
fn yp_hostile(name: &str, matchr: Option<&X>, allr: Option<&(X, bool)>, bind: Option<(&X, &str)>) -> VmCase {
    let mut c = VmCase::new(name, "/y yp:auto.y\n")
        .unordered_log()
        .etc("hosts", "127.0.0.1 localhost\n10.77.0.2 s2\n")
        .domain("dom1")
        .file("yp/dom1/auto.y", YPMAP);
    let mut tcp = String::from("10.77.0.2 tcp 3 ypserv=yp");
    let mut udp = String::from("10.77.0.2 udp 3");
    if let Some(m) = matchr {
        c = c.file("raw/match", &m.0);
        udp.push_str(" raw=yp.3=raw/match");
    }
    if let Some((a, is_stream)) = allr {
        c = c.file("raw/all", &a.0);
        tcp.push_str(&format!(" raw=yp.8={}raw/all", if *is_stream { "stream:" } else { "" }));
    }
    let mut local = String::from("127.0.0.1 tcp - ypbind=dom1@s2");
    if let Some((b, vers)) = bind {
        c = c.file("raw/bind", &b.0);
        local.push_str(&format!(" ypbindvers={vers} raw=ypbind.1=raw/bind"));
    }
    c.net(&format!("{tcp}\n{udp}\n{local}\n")).steps(
        "T0=$(date +%s)\nwaitlog 'mounted indirect on /y\\|failed to startup mount' 700\n\
         note \"map read $([ $(($(date +%s) - T0)) -ge 38 ] && echo slow || echo quick)\"; quiet 0.5\nnote \"$(ls /y 2>&1 | head -5 | tr '\\n' ' ')\"\n\
         trig /y/a; trig /y/b; trig /y/zz\nquiet 0.5\nsnap\nstopd\n",
    )
}

/// A `ypresp_val`: status and value.
fn ypval(status: u32, val: &[u8]) -> X {
    accepted(0).u(status).s(val)
}

/// A `ypresp_all` stream of (key, value), and how it ends.
fn ypall(ents: &[(&[u8], &[u8])], end: X) -> X {
    let mut x = accepted(0);
    for (k, v) in ents {
        x = x.u(1).u(1).s(v).s(k);
    }
    x.raw(&end.0)
}

/// An entire TCP stream (sent with `stream:`): a record mark of `mark`,
/// then `body`.
fn stream(mark: u32, body: &X) -> (X, bool) {
    (X::default().u(mark).raw(&body.0), true)
}

/// A `ypresp_all` reply sent in one record.
fn rec(x: X) -> (X, bool) {
    (x, false)
}

#[test]
#[ignore = "needs the root test VM (make vmcheck)"]
fn vm_hostile_yp_answers() {
    let ents: &[(&[u8], &[u8])] = &[(b"a", b":/etc/autofs"), (b"b", b"s2:/b")];
    let many: Vec<(Vec<u8>, Vec<u8>)> =
        (0..20000).map(|i| (format!("k{i}").into_bytes(), b":/etc/autofs".to_vec())).collect();
    let many_r: Vec<(&[u8], &[u8])> = many.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let big = vec![b'k'; 70000];
    let cases: Vec<(&str, X, (X, bool))> = vec![
        ("vh_yp_huge_trunc", ypval(1, &vec![b'v'; 60000]), rec(ypall(ents, X::default()).cut(60))),
        ("vh_yp_status_many", ypval(7, b"s2:/x"), rec(ypall(&many_r, X::default().u(0)))),
        ("vh_yp_neg_neverend", ypval(-100i32 as u32, b""), rec(ypall(ents, X::default()))),
        (
            "vh_yp_cut_badmore",
            ypval(1, b"s2:/abc").cut(30),
            rec(ypall(ents, X::default().u(5).u(1).s(b"v").s(b"k").u(0))),
        ),
        // The map read's "a" is what ypmatch answers (cut at the NUL): an entry
        // read in the same second as a lookup keeps its old value (C's
        // cache_update() "already seen"), so which one a lookup gets is timing.
        (
            "vh_yp_nul_bigkey",
            ypval(1, b"s2:/a\0b"),
            rec(ypall(&[(&big, b"s2:/big"), (b"a", b"s2:/a")], X::default().u(0))),
        ),
        ("vh_yp_unavail_status", accepted(1), rec(ypall(ents, X::default().u(1).u(-2i32 as u32).s(b"").s(b"").u(0)))),
        (
            "vh_yp_denied_mark",
            X::default().raw(b"XIDX").u(1).u(1).u(1).u(1),
            stream(0x7fff_ffff, &ypall(ents, X::default())),
        ),
        ("vh_yp_short_frag", ypval(1, b"s2:/f"), stream(0x10, &ypall(ents, X::default().u(0)))),
    ];
    for (name, m, a) in &cases {
        check_vm(yp_hostile(name, Some(m), Some(a), None));
    }
}

#[test]
#[ignore = "needs the root test VM (make vmcheck)"]
fn vm_hostile_ypbind() {
    let v3 = |name: &[u8]| accepted(0).u(1).u(1).u(0).u(0).s(name).u(2).u(2);
    let cases: Vec<(&str, X, &str)> = vec![
        ("vh_bind_junk", accepted(0).raw(b"junk"), "3"),
        ("vh_bind_fail7", accepted(0).u(2).u(7), "3"),
        ("vh_bind_failshort", accepted(0).u(2), "3"),
        ("vh_bind_status9", accepted(0).u(9).u(1), "3"),
        ("vh_bind_longname", v3(&vec![b'n'; 2000]), "3"),
        ("vh_bind_nohost", v3(b"no.such.host"), "3"),
        ("vh_bind_netconf", accepted(0).u(1).u(1).u(1).s(b"udp").u(0), "3"),
        ("vh_bind_v2zero", accepted(0).u(1).raw(&[0; 8]), "2"),
        ("vh_bind_v2loop", accepted(0).u(1).raw(&[127, 0, 0, 1, 0, 111, 0, 0]), "2"),
        ("vh_bind_v2short", accepted(0).u(1).raw(&[10, 77]), "2"),
    ];
    for (name, b, vers) in &cases {
        check_vm(yp_hostile(name, None, None, Some((b, vers))));
    }
}

// ---- pings and rpcbind ----

/// Replicated NFS entries `kN` (host `pN`, then `s2`) and singletons `sN`
/// against hosts whose answers to `PROG.PROC` are the variants.
fn probe_case(name: &str, prog_proc: &str, variants: &[(&str, X)]) -> VmCase {
    let mut net = String::from("10.77.0.2 tcp 3,4\n10.77.0.2 udp 3\n");
    let mut hosts = Vec::new();
    let mut map = String::new();
    let mut steps = String::from("ready\n");
    let mut c = VmCase::new(name, "/mnt/a /etc/autofs/auto.a\n").unordered_log();
    for (i, (v, x)) in variants.iter().enumerate() {
        let a = 60 + i as u8;
        hosts.push((a, format!("p{v}")));
        c = c.file(&format!("raw/{v}"), &x.0);
        net.push_str(&format!(
            "10.77.0.{a} tcp 3,4 raw={prog_proc}=raw/{v}\n10.77.0.{a} udp 3 raw={prog_proc}=raw/{v}\n"
        ));
        // s2's weight makes its cost a hundred times its ping time, so a
        // probed host that answers wins and s2 only stands in when it doesn't
        // (equal weights leave the choice to the ping times).
        map.push_str(&format!("k{v} p{v},s2(100):/r{v}\ns{v} p{v}:/s{v}\n"));
        steps.push_str(&format!("trig /mnt/a/k{v}\ntrig /mnt/a/s{v}\n"));
    }
    steps.push_str("quiet 0.5\nsnap\nstopd\n");
    let h: Vec<(u8, &str)> = hosts.iter().map(|(a, n)| (*a, n.as_str())).collect();
    c.net(&net).etc("hosts", &hosts_file(&h)).map("auto.a", &map).steps(&steps)
}

#[test]
#[ignore = "needs the root test VM (make vmcheck)"]
fn vm_hostile_pings() {
    let v: Vec<(&str, X)> = vec![
        ("junk", X::default().raw(b"XIDXjunk")),
        ("short", X::default().raw(b"XIDX").u(1)),
        ("mismatch", accepted(2).u(9).u(1)),
        ("unavail", accepted(1)),
        ("syserr", accepted(5)),
        ("denied", X::default().raw(b"XIDX").u(1).u(1).u(0).u(2).u(2)),
        ("call", X::default().raw(b"XIDX").u(0).u(2).u(100003).u(3).u(0)),
        ("trailing", accepted(0).raw(&[1; 64])),
    ];
    check_vm(probe_case("vh_pings", "nfs.0", &v));
}

#[test]
#[ignore = "needs the root test VM (make vmcheck)"]
fn vm_hostile_rpcbind() {
    // PMAPPROC_GETPORT and RPCBPROC_GETADDR are both procedure 3: each
    // answer is read as a port by the one and an address by the other.
    let v: Vec<(&str, X)> = vec![
        ("short", accepted(0).s(b"10.77.0.2")),
        ("noport", accepted(0).s(b"10.77.0.2.8")),
        ("bigport", accepted(0).s(b"10.77.0.2.999.999")),
        ("letters", accepted(0).s(b"a.b.c.d.e.f")),
        ("other", accepted(0).s(b"10.77.0.2.8.1")),
        ("empty", accepted(0).s(b"")),
        ("long", accepted(0).s(&vec![b'9'; 2000])),
        ("port70000", accepted(0).u(70000)),
        ("unavail", accepted(1)),
    ];
    check_vm(probe_case("vh_rpcbind", "pmap.3", &v));
    // Only rpcbind 4 says PROG_UNAVAIL: version 3 is asked next, and answers.
    check_vm(probe_case("vh_rpcbind_v4", "pmap.4.3", &[("v4unavail", accepted(1))]));
}

// ---- keys from processes walking into mount points ----

const WALK_PROG: &str = "#!/bin/sh\nprintf -- '-fstype=tmpfs :tmpfs\\n'\nprintf '>%s<\\n' \"$1\" >&2\n";

/// Names a process can ask the kernel for: spaces, tabs, newlines, shell
/// and format characters, dashes, dots, non-ASCII, 255 bytes (and 256,
/// which the kernel refuses before autofs sees it), and paths under keys.
const WALK_STEPS: &str = r#"ready 'mounted indirect on /mnt/p'
for k in 'a b' '-x' '--' '$(id)' '`id`' ';id' '%s%n' '*' '?' '[a]' '\' '"' "'" '.hidden' '...' 'é' '&' '#c' '~'; do
  trig "/mnt/p/$k"; trig "/mnt/w/$k"
done
trig "$(printf '/mnt/p/t\tb')"; trig "$(printf '/mnt/p/n\nl')"; trig "$(printf '/mnt/w/n\nl')"
trig "$(printf '/mnt/p/\001\177')"
trig "/mnt/p/$(printf '%0255d' 0)"; trig "/mnt/p/$(printf '%0256d' 0)"; trig "/mnt/w/$(printf '%0255d' 0)"
trig /mnt/p/deep/er/still; trig /mnt/w/deep/er
trig /mnt/p/..; trig /mnt/p/.; trig /mnt/p//x; stat /mnt/p/st >/dev/null 2>&1; note "stat: $?"
cd /mnt/p/cwd 2>/dev/null; note "cd: $?"; cd /
quiet 0.5
note "$(ls -b /mnt/p | sort | tr '\n' ' ')"
note "$(ls -b /mnt/w | sort | tr '\n' ' ')"
snap
stopd
"#;

#[test]
#[ignore = "needs the root test VM (make vmcheck)"]
fn vm_hostile_walk_keys() {
    check_vm(
        VmCase::new("vh_walk", "/mnt/p /etc/autofs/auto.p\n/mnt/w /etc/autofs/auto.w\n")
            .conf("[ autofs ]\nbrowse_mode = no\n")
            .etc_mode("autofs/auto.p", WALK_PROG, 0o755)
            .map("auto.w", "* -fstype=bind :/etc/autofs/&\n")
            .unordered_log()
            .steps(WALK_STEPS),
    );
}

// ---- races ----

const SLOW_PROG: &str = "#!/bin/sh\ncase \"$1\" in\nslow*) sleep 2 ;;\nglacial*) sleep 5 ;;\nmid*) sleep 0.5 ;;\nesac\necho '-fstype=tmpfs :tmpfs'\n";

/// Signals that arrive while lookups are in progress: a reload, a prune
/// and a shutdown, with the walkers still waiting.
#[test]
#[ignore = "needs the root test VM (make vmcheck)"]
fn vm_hostile_signal_races() {
    for (name, sig) in
        [("vh_race_hup", "HUP"), ("vh_race_usr1", "USR1"), ("vh_race_term", "TERM"), ("vh_race_usr2", "USR2")]
    {
        // A prune runs on while the slow lookups finish, so which mounts it
        // catches is timing: once it's over, a second prune takes the rest
        // (waited out to its end; one sent during the first trips C's
        // `ap->state == ST_READY` assertion message), and what is compared is
        // the expiries, not the passes.
        let (drop, settle): (&[&str], &str) = if sig == "USR1" {
            (
                &["expire_proc", "expire_cleanup", "st_expire", "st_prune", "st_ready", "remaining in"],
                "n=0; while [ $(grep -c 'finished, switching from 3 to 1' $LOG) -lt 1 ] && [ $n -lt 100 ]; do n=$((n+1)); sleep 0.1; done\n\
                 sig USR1; n=0; while [ $(grep -c 'finished, switching from 3 to 1' $LOG) -lt 2 ] && [ $n -lt 100 ]; do n=$((n+1)); sleep 0.1; done\n",
            )
        } else {
            (&[], "")
        };
        // A shutdown (TERM, USR2) with lookups in flight races them in C
        // itself: whether its expire pass or the lookups finish first varies.
        // So for those the lookups take far longer than the shutdown, which
        // then always wins (and leaves what they mount behind: QUIRKS.md).
        let shutdown = sig == "TERM" || sig == "USR2";
        let slow = if shutdown { "glacial" } else { "slow" };
        let after = if shutdown {
            "wait $J; note \"slow1 $(cat $C/ovl/s1) slow2 $(cat $C/ovl/s2)\"\nquiet 0.5\n"
        } else {
            "wait $J; note \"slow1 $(cat $C/ovl/s1) slow2 $(cat $C/ovl/s2)\"\ntrig /mnt/p/after\nquiet 0.5\n"
        };
        check_vm(
            VmCase::new(name, "/mnt/p /etc/autofs/auto.p\n")
                .conf("[ autofs ]\nbrowse_mode = no\n")
                .etc_mode("autofs/auto.p", SLOW_PROG, 0o755)
                .unordered_log()
                .drop_lines(drop)
                .steps(&format!(
                    "ready 'mounted indirect on /mnt/p'\ntrig /mnt/p/fast\n\
                     (timeout 20 ls /mnt/p/{slow}1 >/dev/null 2>&1; echo $? > $C/ovl/s1) & J=$!\n(timeout 20 ls /mnt/p/{slow}2 >/dev/null 2>&1; echo $? > $C/ovl/s2) & J=\"$J $!\"\nsleep 1.6; sig {sig}\n{after}{settle}\
                     snap\nstopd\n"
                )),
        );
    }
}

/// Twenty processes walking into one slow key at once (one lookup), and
/// forty into keys of their own (forty request threads).
#[test]
#[ignore = "needs the root test VM (make vmcheck)"]
fn vm_hostile_concurrent_walks() {
    check_vm(
        VmCase::new("vh_concurrent", "/mnt/p /etc/autofs/auto.p\n")
            .conf("[ autofs ]\nbrowse_mode = no\n")
            .etc_mode("autofs/auto.p", SLOW_PROG, 0o755)
            .unordered_log()
            .steps(
                "ready 'mounted indirect on /mnt/p'\nJ=\n\
                 for i in $(seq 1 20); do (timeout 20 ls /mnt/p/mid >/dev/null 2>&1; echo \"same $?\" >> $C/ovl/res) & J=\"$J $!\"; done; wait $J\n\
                 J=; for i in $(seq 1 40); do (timeout 20 ls /mnt/p/mid$i >/dev/null 2>&1; echo \"own $?\" >> $C/ovl/res) & J=\"$J $!\"; done; wait $J\n\
                 note \"$(sort $C/ovl/res | uniq -c | tr -s ' \\n' ' ')\"\nquiet 0.5\n\
                 note \"$(grep -c ' /mnt/p/' /proc/mounts)\"\nstopd\n",
            ),
    );
}

/// Expiry racing with walkers: a one-second timeout, a mount kept busy by a
/// process inside it, and one walked into again just as it expires.
#[test]
#[ignore = "needs the root test VM (make vmcheck)"]
fn vm_hostile_expire_races() {
    check_vm(
        VmCase::new("vh_expire", "/mnt/p /etc/autofs/auto.p --timeout=1\n")
            .conf("[ autofs ]\nbrowse_mode = no\n")
            .etc_mode("autofs/auto.p", SLOW_PROG, 0o755)
            .unordered_log()
            // The expire passes (one a quarter of the timeout) run while the
            // steps wait, so how many there are is timing; the expiries and
            // mounts themselves are compared. So is whether the final
            // SIGTERM lands during a pass (state 2) or between them (1).
            .drop_lines(&["expire_proc", "expire_cleanup", "st_expire", "st_ready", "remaining in", "sig 15 switching"])
            .steps(
                "waitn() { n=0; while [ $(grep -c -- \"$1\" $LOG) -lt $2 ]; do n=$((n+1)); [ $n -gt 200 ] && { note \"timeout waiting for $2 of $1\"; return 1; }; sleep 0.1; done; }\n\
                 ready 'mounted indirect on /mnt/p'\ntrig /mnt/p/busy; trig /mnt/p/free\n\
                 (cd /mnt/p/busy && sleep 4) & J=$!\nwaitn '^umounting /mnt/p/free succeeded$' 1\nnote \"$(grep -c ' /mnt/p/' /proc/mounts)\"\n\
                 trig /mnt/p/free; waitn '^mounted /mnt/p/free$' 2\nwait $J\n\
                 waitn '^umounting /mnt/p/busy succeeded$' 1; waitn '^umounting /mnt/p/free succeeded$' 2\n\
                 note \"$(grep -c ' /mnt/p/' /proc/mounts)\"\nstopd\n",
            ),
    );
}

// ---- exhaustion ----

/// No descriptors left: the daemon's limit is lowered to what it has open,
/// then raised again. Program map lookups need pipes; file map lookups open
/// the map.
#[test]
#[ignore = "needs the root test VM (make vmcheck)"]
fn vm_hostile_no_descriptors() {
    check_vm(
        VmCase::new("vh_nofd", "/mnt/p /etc/autofs/auto.p\n/mnt/f /etc/autofs/auto.f\n")
            .conf("[ autofs ]\nbrowse_mode = no\n")
            .etc_mode("autofs/auto.p", SLOW_PROG, 0o755)
            .map("auto.f", "* -fstype=tmpfs :tmpfs\n")
            .unordered_log()
            .steps(
                "ready 'mounted indirect on /mnt/f'\nn=$(ls /proc/$PID/fd | wc -l)\nprlimit --pid $PID --nofile=$n:$n\n\
                 trig /mnt/p/a; trig /mnt/f/a\nquiet 0.5\nprlimit --pid $PID --nofile=1024:4096\n\
                 trig /mnt/p/b; trig /mnt/f/b\nquiet 0.5\nsnap\nstopd\n",
            ),
    );
}

/// No threads left: the daemon in a pids cgroup at its current count, then
/// let go again.
#[test]
#[ignore = "needs the root test VM (make vmcheck)"]
fn vm_hostile_no_threads() {
    check_vm(
        VmCase::new("vh_nothreads", "/mnt/p /etc/autofs/auto.p\n")
            .conf("[ autofs ]\nbrowse_mode = no\n")
            .etc_mode("autofs/auto.p", SLOW_PROG, 0o755)
            .unordered_log()
            .steps(
                "ready 'mounted indirect on /mnt/p'\nG=/sys/fs/cgroup/autofs-case-$$; mkdir $G\necho $PID > $G/cgroup.procs\n\
                 cat $G/pids.current > $G/pids.max\ntrig /mnt/p/a\nquiet 0.5\necho max > $G/pids.max\n\
                 trig /mnt/p/b\nquiet 0.5\nsnap\nstopd\nrmdir $G\n",
            ),
    );
}
