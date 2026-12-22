// Rust translation of naiveproxy-go e610e492 internal/net/tools/naive/schedule_reference_test.go.
//
// As in reference_test.rs, the output of the Go baseline takes the place of
// the C++ reference program. Go repeats every tenth rotation input on a clock
// one second past its origin. That clock is not injectable here, so the
// baseline is that of the other inputs, and
// test_idle_cleanup_before_first_write_on_young_clock covers the case.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use super::naive_padding_test::SequenceReader;
use super::naive_proxy_test::{
    advance, new_test_getter, settle_until, with_origin, write_now, TestDial, TestOrigin,
};
use super::reference_test::{le_u64, Comparison};
use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};
use crate::internal::net::base;
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::testutil::settle;

async fn resource_trace(o: &Rc<TestOrigin>, s: &[u8]) -> Vec<Vec<u8>> {
    // The first request is the root document which the test feeds.
    let root = Cell::new(true);
    o.set_respond(move |_, st| {
        if root.replace(false) {
            st.end.set(None);
        }
    });
    let p = o.proxy(1);
    p.context
        .delegate
        .entropy
        .replace(Some(Box::new(SequenceReader(le_u64(s)))));
    let g = new_test_getter(&p);
    g.start(None, 0);
    settle().await;
    let root = o.stream(0);
    assert!(
        root.pending_read.borrow().is_some(),
        "the root document is not read"
    );
    for block in s[9..].chunks(usize::from(s[8]) + 1) {
        root.feed(block);
        settle_until(|| root.pending_read.borrow().is_some()).await;
    }
    root.finish(base::OK);
    settle().await;
    let count = g.requests.borrow().len() - 1;
    for _ in 0..5 {
        g.start_one();
        settle().await;
    }
    let ext: HashMap<_, _> = g
        .requests
        .borrow()
        .iter()
        .map(|r| (r.path.clone(), r.ext.clone()))
        .collect();
    let mut trace = String::new();
    for (i, r) in o.requests.borrow()[1..].iter().enumerate() {
        let path = r.get(":path");
        trace += &format!(
            "{}{}:{path},{}",
            if i < count { '+' } else { '*' },
            path.len(),
            ext[&path]
        );
    }
    g.reset(true);
    drop(g);
    settle().await;
    o.discard(p);
    vec![trace.into_bytes()]
}

async fn rotation_trace(o: &Rc<TestOrigin>, s: &[u8]) -> Vec<Vec<u8>> {
    let seconds = |pos: usize| i32::from(s[pos]) * 256 + i32::from(s[pos + 1]);
    let scheme = if s[1] != 0 { "https" } else { "http" };
    let options = Options {
        idle_timeout: seconds(2),
        tunnel_timeout: seconds(4),
        proxy: format!("{scheme}://proxy.test:8443"),
        insecure_concurrency: i32::from(s[0]),
        ..Default::default()
    };
    // Go: failFirstHandshake. Only a new HTTPS partition takes
    // DoPreambleComplete. Match its injected result in the C++ trace,
    // including the failure path.
    let fail_preamble = Rc::new(Cell::new(false));
    let (seen, fail) = (RefCell::new(Vec::new()), fail_preamble.clone());
    o.fail_tls.replace(Some(Box::new(move |nak| {
        if seen.borrow().contains(nak) {
            return base::OK;
        }
        seen.borrow_mut().push(nak.clone());
        if fail.get() {
            base::ERR_FAILED
        } else {
            base::OK
        }
    })));
    let p = o.proxy_with(options, normal_socket_pool_limits());
    let mut all = Vec::new();
    let mut trace = String::new();
    // The server-facing Push stamps the connection, where Go sets lastWriteTime.
    async fn touch(p: &Proxy, id: u32, c: &mut TunnelStream) {
        let stamped =
            || !p.has_connection(id) || p.connection(id).get_last_write_time() == TimeTicks::now();
        if !stamped() {
            assert_eq!(write_now(c, b"x"), Ok(1));
            settle_until(stamped).await;
        }
    }
    for step in s[6..].chunks(4) {
        let mut ms = i64::from(step[0]) * 256 + i64::from(step[1]);
        if ms & 0x8000 != 0 {
            ms &= 0x7fff;
        } else {
            ms *= 1000;
        }
        advance(TimeDelta::from_milliseconds(ms)).await;
        let flags = step[2];
        if flags & 1 != 0 {
            let id = p.next_id.get();
            let index = id % u32::from(s[0]);
            let getter = |p: &Proxy| {
                p.tunnels
                    .borrow()
                    .get(&index)
                    .and_then(|t| t.url_getter.clone())
            };
            let previous = getter(&p);
            fail_preamble.set(flags & 2 != 0);
            let d = TestDial::start(&p);
            settle_until(|| !d.is_pending()).await;
            let mut c = d.take().unwrap();
            trace.push(match (getter(&p), previous) {
                (None, _) => 'C',
                (Some(getter), Some(previous)) if Rc::ptr_eq(&getter, &previous) => 'S',
                _ => 'P',
            });
            if flags & 4 != 0 {
                touch(&p, id, &mut c).await;
            }
            all.push((id, c));
        }
        if flags & 8 != 0 && !all.is_empty() {
            let index = usize::from(step[3]) % all.len();
            let (id, c) = &mut all[index];
            touch(&p, *id, c).await;
        }
        if flags & 16 != 0 {
            p.sweep();
        }
        trace.push('[');
        for (i, (id, _)) in all.iter().enumerate() {
            if p.has_connection(*id) {
                trace += &format!("{i},");
            }
        }
        trace.push(']');
    }
    drop(all);
    settle().await;
    o.discard(p);
    vec![trace.into_bytes()]
}

#[tokio::test(start_paused = true)]
async fn test_preamble_read_and_selection_reference() {
    with_origin(|o| async move {
        let mut r = Rand::new(154);
        let mut comparison = Comparison::default();
        for i in 0..2100 {
            let mut input = vec![b'X'; 10];
            r.read(&mut input[1..]);
            if i < 256 {
                input[9] = i as u8;
            }
            let tags = r.intn(12) + 1;
            let mut pick = |items: &[&'static str]| items[r.intn(items.len())];
            for _ in 0..tags {
                let tag = pick(&[
                    "<link href=",
                    "<img src=",
                    "<script src=",
                    "<IMG SRC=",
                    "<link disabled HREF = ",
                    "<link href=",
                ]);
                let quote = pick(&["'", "\"", ""]);
                let base = pick(&[
                    "",
                    "/",
                    "/a/../",
                    "../",
                    "//proxy.test/",
                    "//proxy.test:8443/",
                    "https://p:8443/",
                    "http://PROXY.Test:8443/",
                    "https://proxy.test:8443/",
                    "https://user:p@proxy.test:8443/",
                    "file:///",
                    "//proxy.test:443/",
                    "/xy\\",
                ]);
                let name = pick(&["a", "a", "b", "f.o", "@.", "%", "é", "d /e", "a%2fb", ""]);
                let ext = pick(&[
                    "css", "js", "js", "png", "gif", "jpg", "jpeg", "webp", "bmp", "avif", "jxl",
                    "JS", "exe", "ico", "css",
                ]);
                let suffix = pick(&[
                    "", "?x=1#y", "#section", "?", ";ver=2", "/", "#?x", "?a= a", "",
                ]);
                input.extend_from_slice(
                    format!("{tag}{quote}{base}{name}.{ext}{suffix}{quote}>").as_bytes(),
                );
            }
            comparison.add(&input, &resource_trace(&o, &input[1..]).await);
        }
        comparison.check(
            (
                2100,
                "d1064b374e3fbe3fede3abb39bd87bf323f2136ec7024daf9b96b050f5bc9b32",
            ),
            (
                2100,
                "1f653b2a089fb9a355dfcf1b0fe23b5cc38a1ff9448a215f0b11657abaa0907a",
            ),
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_rotation_reference() {
    with_origin(|o| async move {
        let mut r = Rand::new(1843);
        let mut comparison = Comparison::default();
        let steps = [
            0, 1, 2, 59, 60, 61, 599, 600, 601, 1200, 1799, 1800, 1801, 3600,
        ];
        for i in 0..2200 {
            let mut b = vec![b'A', r.intn(6) as u8 + 1, (i % 3) as u8];
            let (mut idle, mut tunnel) = (600, 1800);
            if i >= 1100 {
                let values = [1, 2, 7, 19, 20, 59, 60, 61, 300, 600, 601, 1800, 65535];
                idle = values[r.intn(values.len())];
                tunnel = values[r.intn(values.len())];
            }
            b.extend_from_slice(&(idle as u16).to_be_bytes());
            b.extend_from_slice(&(tunnel as u16).to_be_bytes());
            for j in 0..20 {
                let mut dt = steps[r.intn(steps.len())];
                if i >= 1100 && r.intn(2) == 1 {
                    // Go: & binds tighter than |.
                    dt = 0x8000 | ((idle * 100 + r.intn(3) as i32 - 1) & 0x7fff);
                }
                let mut flags = r.intn(32) as u8;
                if j == 0 {
                    flags |= 1;
                }
                b.extend_from_slice(&[(dt >> 8) as u8, dt as u8, flags, r.intn(256) as u8]);
            }
            comparison.add(&b, &rotation_trace(&o, &b[1..]).await);
        }
        comparison.check(
            (
                2200,
                "26f80efa6dc7967051e23cd52f5d6df1b0eed28ea7ae78bc192818e7e64eb783",
            ),
            (
                2200,
                "bb32c0247121854834d5a6645f96d8e58994bd34a627cb57fcf7dd6f644787ed",
            ),
        );
    })
    .await;
}
