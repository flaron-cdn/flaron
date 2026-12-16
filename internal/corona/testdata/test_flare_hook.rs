// test_flare_hook.rs
//
// Corona hook API test fixture. Compiled to wasm32-unknown-unknown cdylib.
// Exercises the expanded hook API with 8 test scenarios:
//
//   1. Basic body hook: register + callback reads/writes body
//   2. Header + body hook from one flare: correct phase ordering
//   3. Multiple hooks at different priorities
//   4. Hook that traps (wasm panic): containment test
//   5. Register 16 hooks (shared cap), then 17th rejected
//   6. Priority clamp: out-of-range priorities rejected
//   7. X-Flaron-* header filter: reserved prefix rejected
//   8. Body mutation: read body, uppercase all bytes, write back
//
// Build: see testdata/build.sh (add test_flare_hook target)
//
// Consumers:
//   - remy   D4 deploy action end-to-end test
//   - kai    G10 hook API coverage
//   - maren  T4.x verification series

#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[link(wasm_import_module = "flaron/v1")]
extern "C" {
    fn req_url() -> i64;
    fn resp_set_status(status: i32);
    fn resp_header_set(name_ptr: i32, name_len: i32, val_ptr: i32, val_len: i32);
    fn resp_body_set(body_ptr: i32, body_len: i32);
    fn resp_body_get() -> i64;
    fn register_response_hook(
        name_ptr: i32, name_len: i32,
        priority: i32,
        hname_ptr: i32, hname_len: i32,
        hval_ptr: i32, hval_len: i32,
    ) -> i32;
    fn register_response_body_hook(
        name_ptr: i32, name_len: i32,
        priority: i32,
        export_ptr: i32, export_len: i32,
    ) -> i32;
}

const ACTION_RESPOND: i64 = 1;

static mut SCRATCH: [u8; 8192] = [0; 8192];

unsafe fn scratch_ptr() -> *mut u8 {
    SCRATCH.as_mut_ptr()
}

unsafe fn write_str(offset: usize, s: &[u8]) -> (i32, i32) {
    let p = scratch_ptr().add(offset);
    for i in 0..s.len() {
        *p.add(i) = s[i];
    }
    (p as i32, s.len() as i32)
}

unsafe fn read_ptrlen(packed: i64) -> Option<&'static [u8]> {
    if packed == 0 {
        return None;
    }
    let ptr = (packed >> 32) as u32 as usize;
    let len = (packed & 0xFFFF_FFFF) as u32 as usize;
    if len == 0 {
        return Some(&[]);
    }
    Some(core::slice::from_raw_parts(ptr as *const u8, len))
}

fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    for i in 0..a.len() {
        if a[i] != b[i] { return false; }
    }
    true
}

fn find_byte(s: &[u8], b: u8) -> Option<usize> {
    for i in 0..s.len() {
        if s[i] == b { return Some(i); }
    }
    None
}

fn path_only(url: &[u8]) -> &[u8] {
    match find_byte(url, b'?') {
        Some(i) => &url[..i],
        None => url,
    }
}

unsafe fn respond_with(body: &[u8]) {
    resp_set_status(200);
    let (p, l) = write_str(4096, body);
    resp_body_set(p, l);
}

unsafe fn encode_i32(rc: i32) {
    let mut buf = [b'?'; 12];
    let neg = rc < 0;
    let mut n = if rc < 0 { (rc as i64).unsigned_abs() as u32 } else { rc as u32 };
    let mut idx = buf.len();
    if n == 0 {
        idx -= 1;
        buf[idx] = b'0';
    } else {
        while n > 0 {
            idx -= 1;
            buf[idx] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    if neg {
        idx -= 1;
        buf[idx] = b'-';
    }
    respond_with(&buf[idx..]);
}

#[no_mangle]
pub extern "C" fn handle_request() -> i64 {
    unsafe { dispatch() }
}

// Scenario 1: basic body hook callback.
// Reads body via resp_body_get, appends "-hooked", writes via resp_body_set.
#[no_mangle]
pub extern "C" fn body_hook_basic() {
    unsafe {
        let body = read_ptrlen(resp_body_get()).unwrap_or(b"");
        let mut out = [0u8; 1024];
        let mut len = 0usize;
        for i in 0..body.len() {
            if len >= out.len() { break; }
            out[len] = body[i];
            len += 1;
        }
        let suffix = b"-hooked";
        for i in 0..suffix.len() {
            if len >= out.len() { break; }
            out[len] = suffix[i];
            len += 1;
        }
        let (p, l) = write_str(4096, &out[..len]);
        resp_body_set(p, l);
    }
}

// Scenario 2: body hook callback that fires after the header hook.
// Sets X-Body-Phase header and rewrites body to "body-phase-done".
#[no_mangle]
pub extern "C" fn body_hook_with_header() {
    unsafe {
        let (np, nl) = write_str(0, b"X-Body-Phase");
        let (vp, vl) = write_str(64, b"fired");
        resp_header_set(np, nl, vp, vl);
        let (bp, bl) = write_str(4096, b"body-phase-done");
        resp_body_set(bp, bl);
    }
}

// Scenario 3: priority-ordered callbacks. Three at different priorities.
// Each appends its label to the body so test can verify ordering.
#[no_mangle]
pub extern "C" fn body_hook_prio_low() {
    unsafe {
        let body = read_ptrlen(resp_body_get()).unwrap_or(b"");
        let mut out = [0u8; 1024];
        let mut len = 0usize;
        for i in 0..body.len() {
            if len >= out.len() { break; }
            out[len] = body[i];
            len += 1;
        }
        let tag = b":low";
        for i in 0..tag.len() {
            if len >= out.len() { break; }
            out[len] = tag[i];
            len += 1;
        }
        let (p, l) = write_str(4096, &out[..len]);
        resp_body_set(p, l);
    }
}

#[no_mangle]
pub extern "C" fn body_hook_prio_mid() {
    unsafe {
        let body = read_ptrlen(resp_body_get()).unwrap_or(b"");
        let mut out = [0u8; 1024];
        let mut len = 0usize;
        for i in 0..body.len() {
            if len >= out.len() { break; }
            out[len] = body[i];
            len += 1;
        }
        let tag = b":mid";
        for i in 0..tag.len() {
            if len >= out.len() { break; }
            out[len] = tag[i];
            len += 1;
        }
        let (p, l) = write_str(4096, &out[..len]);
        resp_body_set(p, l);
    }
}

#[no_mangle]
pub extern "C" fn body_hook_prio_high() {
    unsafe {
        let body = read_ptrlen(resp_body_get()).unwrap_or(b"");
        let mut out = [0u8; 1024];
        let mut len = 0usize;
        for i in 0..body.len() {
            if len >= out.len() { break; }
            out[len] = body[i];
            len += 1;
        }
        let tag = b":high";
        for i in 0..tag.len() {
            if len >= out.len() { break; }
            out[len] = tag[i];
            len += 1;
        }
        let (p, l) = write_str(4096, &out[..len]);
        resp_body_set(p, l);
    }
}

// Scenario 4: hook that traps. Panics to test containment.
#[no_mangle]
pub extern "C" fn body_hook_trap() {
    core::arch::wasm32::unreachable()
}

// Scenario 8: uppercase all body bytes.
#[no_mangle]
pub extern "C" fn body_hook_uppercase() {
    unsafe {
        let body = read_ptrlen(resp_body_get()).unwrap_or(b"");
        let mut out = [0u8; 2048];
        let len = if body.len() > out.len() { out.len() } else { body.len() };
        for i in 0..len {
            let b = body[i];
            out[i] = if b >= b'a' && b <= b'z' { b - 32 } else { b };
        }
        let (p, l) = write_str(4096, &out[..len]);
        resp_body_set(p, l);
    }
}

unsafe fn dispatch() -> i64 {
    let url_packed = req_url();
    let url = match read_ptrlen(url_packed) {
        Some(s) => s,
        None => return ACTION_RESPOND << 32,
    };
    let path = path_only(url);

    // --- Scenario 1: basic body hook ---
    if bytes_eq(path, b"/hook/body-basic") {
        let (np, nl) = write_str(0, b"basic-body");
        let (ep, el) = write_str(64, b"body_hook_basic");
        let rc = register_response_body_hook(np, nl, 60, ep, el);
        encode_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // --- Scenario 2: header hook + body hook from same flare ---
    if bytes_eq(path, b"/hook/header-and-body") {
        let (np, nl) = write_str(0, b"hdr-hook");
        let (hnp, hnl) = write_str(64, b"X-Header-Phase");
        let (hvp, hvl) = write_str(128, b"fired");
        let rc1 = register_response_hook(np, nl, 55, hnp, hnl, hvp, hvl);
        if rc1 != 0 {
            encode_i32(rc1);
            return ACTION_RESPOND << 32;
        }

        let (np2, nl2) = write_str(192, b"body-after-hdr");
        let (ep, el) = write_str(256, b"body_hook_with_header");
        let rc2 = register_response_body_hook(np2, nl2, 55, ep, el);
        encode_i32(rc2);
        return ACTION_RESPOND << 32;
    }

    // --- Scenario 3: multiple hooks at different priorities ---
    if bytes_eq(path, b"/hook/priority-order") {
        let (np1, nl1) = write_str(0, b"prio-high");
        let (ep1, el1) = write_str(64, b"body_hook_prio_high");
        let rc1 = register_response_body_hook(np1, nl1, 90, ep1, el1);
        if rc1 != 0 { encode_i32(rc1); return ACTION_RESPOND << 32; }

        let (np2, nl2) = write_str(128, b"prio-low");
        let (ep2, el2) = write_str(192, b"body_hook_prio_low");
        let rc2 = register_response_body_hook(np2, nl2, 50, ep2, el2);
        if rc2 != 0 { encode_i32(rc2); return ACTION_RESPOND << 32; }

        let (np3, nl3) = write_str(256, b"prio-mid");
        let (ep3, el3) = write_str(320, b"body_hook_prio_mid");
        let rc3 = register_response_body_hook(np3, nl3, 70, ep3, el3);
        encode_i32(rc3);
        return ACTION_RESPOND << 32;
    }

    // --- Scenario 4: hook that traps ---
    if bytes_eq(path, b"/hook/trap") {
        let (np, nl) = write_str(0, b"trap-hook");
        let (ep, el) = write_str(64, b"body_hook_trap");
        let rc = register_response_body_hook(np, nl, 60, ep, el);
        encode_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // --- Scenario 4b: trap + survivor: register trap hook then a valid hook ---
    if bytes_eq(path, b"/hook/trap-and-survivor") {
        let (np1, nl1) = write_str(0, b"trap-hook");
        let (ep1, el1) = write_str(64, b"body_hook_trap");
        let rc1 = register_response_body_hook(np1, nl1, 55, ep1, el1);
        if rc1 != 0 { encode_i32(rc1); return ACTION_RESPOND << 32; }

        let (np2, nl2) = write_str(128, b"survivor");
        let (ep2, el2) = write_str(192, b"body_hook_basic");
        let rc2 = register_response_body_hook(np2, nl2, 60, ep2, el2);
        encode_i32(rc2);
        return ACTION_RESPOND << 32;
    }

    // --- Scenario 5: capacity exhaustion ---
    // Register 16 hooks (the cap), then try a 17th.
    // Returns the result of the 17th registration attempt.
    if bytes_eq(path, b"/hook/cap-exhaust") {
        let mut i: i32 = 0;
        while i < 16 {
            let name_buf = [b'h', b'0' + ((i / 10) % 10) as u8, b'0' + (i % 10) as u8];
            let (np, nl) = write_str(0, &name_buf);
            let (hnp, hnl) = write_str(64, b"X-Cap-Test");
            let (hvp, hvl) = write_str(128, b"v");
            let priority = 50 + (i % 49);
            let rc = register_response_hook(np, nl, priority, hnp, hnl, hvp, hvl);
            if rc != 0 {
                encode_i32(rc);
                return ACTION_RESPOND << 32;
            }
            i += 1;
        }
        let (np17, nl17) = write_str(0, b"overflow");
        let (hnp17, hnl17) = write_str(64, b"X-Overflow");
        let (hvp17, hvl17) = write_str(128, b"x");
        let rc17 = register_response_hook(np17, nl17, 60, hnp17, hnl17, hvp17, hvl17);
        encode_i32(rc17);
        return ACTION_RESPOND << 32;
    }

    // --- Scenario 6a: priority too low ---
    if bytes_eq(path, b"/hook/priority-low") {
        let (np, nl) = write_str(0, b"low-pri");
        let (hnp, hnl) = write_str(64, b"X-Lo");
        let (hvp, hvl) = write_str(128, b"x");
        let rc = register_response_hook(np, nl, 49, hnp, hnl, hvp, hvl);
        encode_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // --- Scenario 6b: priority too high ---
    if bytes_eq(path, b"/hook/priority-high") {
        let (np, nl) = write_str(0, b"high-pri");
        let (hnp, hnl) = write_str(64, b"X-Hi");
        let (hvp, hvl) = write_str(128, b"x");
        let rc = register_response_hook(np, nl, 99, hnp, hnl, hvp, hvl);
        encode_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // --- Scenario 6c: priority bounds for body hook ---
    if bytes_eq(path, b"/hook/body-priority-low") {
        let (np, nl) = write_str(0, b"lo-body");
        let (ep, el) = write_str(64, b"body_hook_basic");
        let rc = register_response_body_hook(np, nl, 49, ep, el);
        encode_i32(rc);
        return ACTION_RESPOND << 32;
    }

    if bytes_eq(path, b"/hook/body-priority-high") {
        let (np, nl) = write_str(0, b"hi-body");
        let (ep, el) = write_str(64, b"body_hook_basic");
        let rc = register_response_body_hook(np, nl, 99, ep, el);
        encode_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // --- Scenario 7: X-Flaron-* reserved prefix ---
    if bytes_eq(path, b"/hook/reserved-header") {
        let (np, nl) = write_str(0, b"bad-hdr");
        let (hnp, hnl) = write_str(64, b"X-Flaron-Spam");
        let (hvp, hvl) = write_str(128, b"rejected");
        let rc = register_response_hook(np, nl, 60, hnp, hnl, hvp, hvl);
        encode_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // --- Scenario 7b: lowercase variant should also be rejected ---
    if bytes_eq(path, b"/hook/reserved-header-lower") {
        let (np, nl) = write_str(0, b"bad-hdr-lc");
        let (hnp, hnl) = write_str(64, b"x-flaron-sneak");
        let (hvp, hvl) = write_str(128, b"rejected");
        let rc = register_response_hook(np, nl, 60, hnp, hnl, hvp, hvl);
        encode_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // --- Scenario 8: body mutation (uppercase) ---
    if bytes_eq(path, b"/hook/uppercase") {
        let (np, nl) = write_str(0, b"upper-hook");
        let (ep, el) = write_str(64, b"body_hook_uppercase");
        let rc = register_response_body_hook(np, nl, 60, ep, el);
        encode_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // --- Valid header hook (happy path) ---
    if bytes_eq(path, b"/hook/header-basic") {
        let (np, nl) = write_str(0, b"basic-hdr");
        let (hnp, hnl) = write_str(64, b"X-Test");
        let (hvp, hvl) = write_str(128, b"present");
        let rc = register_response_hook(np, nl, 60, hnp, hnl, hvp, hvl);
        encode_i32(rc);
        return ACTION_RESPOND << 32;
    }

    respond_with(b"unknown-path");
    ACTION_RESPOND << 32
}
