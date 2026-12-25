//! What reading a request takes in memory: no more than what the client sent, whatever it is. A program of its own, for
//! its allocator, which counts what each thread has.

use dx_core::util::{parse_cookies, parse_multipart, parse_query, Part, MAX_PARTS};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// The system's allocator, counting the bytes that each thread has (LIVE) and the most that it has had (PEAK).
struct Counting;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn count(bytes: isize) {
    let live = LIVE.get() + bytes;
    LIVE.set(live);
    PEAK.set(PEAK.get().max(live));
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        System.dealloc(ptr, layout)
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size as isize); // Both at once, while the old one is copied
        count(-(layout.size() as isize));
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most memory that `read` has at once.
fn peak<T>(read: impl FnOnce() -> T) -> usize {
    let before = LIVE.get();
    PEAK.set(before);
    drop(read());
    (PEAK.get() - before) as usize
}

/// The bytes of each text that the tests read.
const SIZE: usize = 256 << 10;

/// `start`, then `unit` as many times as fit, and `end`: SIZE bytes, or a few less.
fn filled(start: &str, unit: &str, end: &str) -> Vec<u8> {
    let times = (SIZE - start.len() - end.len()) / unit.len();
    [start, &unit.repeat(times), end].concat().into_bytes()
}

/// A form takes no more memory than its body and the list of its parts, whatever its headers have. The parameters of a
/// header were kept in a list without a limit: with one of `;a;a;a…`, a body of 1 MiB took some 40, out of the memory
/// limit of the scripts and before any of them ran (review of v2.5.5, B1).
#[test]
fn a_form_takes_no_more_than_its_body() {
    const PART: &str = "--b\r\nContent-Disposition: form-data; name=x";
    const END: &str = "\r\n\r\n1\r\n--b--";
    const LIST: usize = 2 * MAX_PARTS * size_of::<Part>(); // Twice: it grows
    let long = "x".repeat(SIZE / MAX_PARTS - 60);
    let forms = [
        ("parameters", filled(PART, ";a", END)),
        ("parameters with a value", filled(PART, ";a=1", END)),
        ("parameters with a value between quotes", filled(PART, ";a=\"1\"", END)),
        ("empty parameters", filled(PART, ";", END)),
        ("names", filled(PART, ";name=x", END)),
        ("a long name", filled(PART, "x", END)),
        ("a long name between quotes", filled(&format!("{PART}; name=\""), "x", &format!("\"{END}"))),
        ("a long name of a file", filled(&format!("{PART}; filename=\""), "%22", &format!("\"{END}"))),
        ("headers", filled(PART, "\r\nContent-Type: text/plain", END)),
        ("headers with a name", filled(PART, "\r\nContent-Disposition: form-data; name=x", END)),
        ("parts", filled("", &format!("{PART}\r\n\r\n1\r\n"), "--b--")),
        ("parts with a long name", filled("", &format!("{PART}{long}\r\n\r\n1\r\n"), "--b--")),
    ];
    for (what, body) in &forms {
        let read = || parse_multipart(b"multipart/form-data; boundary=b", body).expect(what);
        assert!(read()[0].name.starts_with(b"x"), "{what}");
        let taken = peak(read);
        assert!(taken <= body.len() + LIST, "{what}: {taken} bytes for a body of {}", body.len());
    }
    // The Content-Type of the request is read the same way
    let content_type = filled("multipart/form-data", ";a", "; boundary=b");
    let taken = peak(|| parse_multipart(&content_type, b"--b--").expect("a form without parts"));
    assert!(taken < 1024, "{taken} bytes for a Content-Type of {}", content_type.len());
}

/// Nor do a query, a form of pairs and the cookies, of which 1000 pairs are read.
#[test]
fn pairs_take_no_more_than_their_text() {
    for unit in ["a&", "a=1&", "%61=%62&", "&", "a"] {
        let query = filled("", unit, "");
        let taken = peak(|| parse_query(&query));
        assert!(taken <= query.len() + 1024, "a query of {unit:?}: {taken} bytes for {}", query.len());
    }
    for unit in ["a=1;", "a=\"1\"; ", ";", "a;", "a="] {
        let cookies = filled("", unit, "");
        let taken = peak(|| parse_cookies(&cookies));
        assert!(taken <= cookies.len() + 1024, "cookies of {unit:?}: {taken} bytes for {}", cookies.len());
    }
}
