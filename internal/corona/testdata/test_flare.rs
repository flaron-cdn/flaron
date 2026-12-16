// test_flare.rs — Comprehensive Corona host-API test fixture.
//
// Compiled to a single wasm32-unknown-unknown cdylib. The dispatcher reads
// the request URL via req_url and invokes the host function(s) named in
// the path. The dispatcher writes results into the response body via
// resp_body_set so the Go test can assert on the side effect.
//
// Build: see testdata/build.sh

#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! { loop {} }

// ----- Host imports (flaron/v1) -----

#[link(wasm_import_module = "flaron/v1")]
extern "C" {
    fn req_method() -> i64;
    fn req_url() -> i64;
    fn req_header_get(name_ptr: i32, name_len: i32) -> i64;
    fn req_body() -> i64;

    fn resp_set_status(status: i32);
    fn resp_header_set(name_ptr: i32, name_len: i32, val_ptr: i32, val_len: i32);
    fn resp_body_set(body_ptr: i32, body_len: i32);

    fn beam_fetch(url_ptr: i32, url_len: i32, opts_ptr: i32, opts_len: i32) -> i64;

    fn log_info(ptr: i32, len: i32);
    fn log_warn(ptr: i32, len: i32);
    fn log_error(ptr: i32, len: i32);

    fn crypto_hash(args_ptr: i32, args_len: i32) -> i64;
    fn crypto_hmac(args_ptr: i32, args_len: i32) -> i64;
    fn crypto_sign_jwt(args_ptr: i32, args_len: i32) -> i64;
    fn crypto_encrypt_aes(args_ptr: i32, args_len: i32) -> i64;
    fn crypto_decrypt_aes(args_ptr: i32, args_len: i32) -> i64;
    fn crypto_random_bytes(length: i32) -> i64;

    fn encoding_base64_encode(ptr: i32, len: i32) -> i64;
    fn encoding_base64_decode(ptr: i32, len: i32) -> i64;
    fn encoding_hex_encode(ptr: i32, len: i32) -> i64;
    fn encoding_hex_decode(ptr: i32, len: i32) -> i64;
    fn encoding_url_encode(ptr: i32, len: i32) -> i64;
    fn encoding_url_decode(ptr: i32, len: i32) -> i64;

    fn id_uuid(args_ptr: i32, args_len: i32) -> i64;
    fn id_ulid() -> i64;
    fn id_nanoid(length: i32) -> i64;
    fn id_ksuid() -> i64;
    fn id_snowflake() -> i64;

    fn timestamp(args_ptr: i32, args_len: i32) -> i64;

    fn spark_get(key_ptr: i32, key_len: i32) -> i64;
    fn spark_set(key_ptr: i32, key_len: i32, val_ptr: i32, val_len: i32, ttl: i32) -> i32;
    fn spark_delete(key_ptr: i32, key_len: i32);
    fn spark_list() -> i64;
    fn spark_pull(node_ptr: i32, node_len: i32, keys_ptr: i32, keys_len: i32) -> i32;

    fn plasma_get(key_ptr: i32, key_len: i32) -> i64;
    fn plasma_set(key_ptr: i32, key_len: i32, val_ptr: i32, val_len: i32) -> i32;
    fn plasma_delete(key_ptr: i32, key_len: i32) -> i32;
    fn plasma_increment(key_ptr: i32, key_len: i32, delta: i64) -> i64;
    fn plasma_decrement(key_ptr: i32, key_len: i32, delta: i64) -> i64;
    fn plasma_list() -> i64;

    fn secret_get(key_ptr: i32, key_len: i32) -> i64;
    fn snowflake_id() -> i64;

    fn ws_send(data_ptr: i32, data_len: i32) -> i32;
    fn ws_close_conn(code: i32);
    fn ws_conn_id() -> i64;
    fn ws_event_type() -> i64;
    fn ws_event_data() -> i64;
    fn ws_close_code() -> i32;
}

// ----- Action codes -----
const ACTION_RESPOND: i64 = 1;
const ACTION_TRANSFORM: i64 = 2;
const ACTION_PASSTHROUGH: i64 = 3;

// ----- A small bump arena for the guest. The host writes data into our
//       linear memory at a tracked offset starting at 4096; we use a
//       separate arena starting near the top of page 0 (256 bytes from end)
//       and grow downward... Actually we'll just use a static buffer in
//       .bss / .data which lives somewhere safely above the host's region.

static mut SCRATCH: [u8; 8192] = [0; 8192];

unsafe fn scratch_ptr() -> *mut u8 { SCRATCH.as_mut_ptr() }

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

// Compare two byte slices for equality.
fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    for i in 0..a.len() {
        if a[i] != b[i] { return false; }
    }
    true
}

// Check if `s` starts with `prefix`.
fn starts_with(s: &[u8], prefix: &[u8]) -> bool {
    if s.len() < prefix.len() { return false; }
    for i in 0..prefix.len() {
        if s[i] != prefix[i] { return false; }
    }
    true
}

// Find a substring; returns Some(offset) if found.
fn find_byte(s: &[u8], b: u8) -> Option<usize> {
    for i in 0..s.len() {
        if s[i] == b { return Some(i); }
    }
    None
}

// Strip the path component (drop the leading scheme/host/etc, keep "/...")
// The host passes the full URL.RequestURI() which begins with "/".
// We just trim a possible querystring.
fn path_only(url: &[u8]) -> &[u8] {
    match find_byte(url, b'?') {
        Some(i) => &url[..i],
        None => url,
    }
}

// Set a 200 status with the given body.
unsafe fn respond_with(body: &[u8]) {
    resp_set_status(200);
    let (p, l) = write_str(2048, body);
    resp_body_set(p, l);
}

// Encode a signed i32 as a decimal ASCII string and respond with it.
// Negative values are prefixed with '-'. Used for spark_pull and any other
// host fn that may return either a non-negative count or a negative error
// code (sign convention: success >=0, error <0 with abs value as the code).
unsafe fn encode_signed_i32(rc: i32) {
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

unsafe fn dispatch() -> i64 {
    let url_packed = req_url();
    let url = match read_ptrlen(url_packed) { Some(s) => s, None => return ACTION_RESPOND << 32 };
    let path = path_only(url);

    // ----- Basic respond -----
    if bytes_eq(path, b"/respond") {
        let (np, nl) = write_str(0, b"X-Test");
        let (vp, vl) = write_str(64, b"hello");
        resp_header_set(np, nl, vp, vl);
        respond_with(b"ok");
        return ACTION_RESPOND << 32;
    }

    // ----- Action variants -----
    if bytes_eq(path, b"/passthrough") {
        return ACTION_PASSTHROUGH << 32;
    }
    if bytes_eq(path, b"/transform") {
        return ACTION_TRANSFORM << 32;
    }
    // /transform-modify exercises the transform-mode override contract:
    // the flare sets a non-zero status, adds a header via resp_header_set,
    // and replaces the body via resp_body_set, then returns ACTION_TRANSFORM.
    // The host middleware applies these as overrides on top of the origin
    // response (status non-zero overrides, headers Set() merged, body
    // non-empty replaces). pkg/coronatest's InvokeTransform helper asserts
    // the merge contract end-to-end.
    if bytes_eq(path, b"/transform-modify") {
        resp_set_status(202);
        let (np, nl) = write_str(0, b"X-Transform");
        let (vp, vl) = write_str(64, b"applied");
        resp_header_set(np, nl, vp, vl);
        let (bp, bl) = write_str(128, b"transformed");
        resp_body_set(bp, bl);
        return ACTION_TRANSFORM << 32;
    }
    // /transform-headers-only sets a header but leaves status zero and
    // body empty. The merge contract should preserve the origin status
    // and origin body, only adding the new header.
    if bytes_eq(path, b"/transform-headers-only") {
        let (np, nl) = write_str(0, b"X-Transform-Header");
        let (vp, vl) = write_str(64, b"merged");
        resp_header_set(np, nl, vp, vl);
        return ACTION_TRANSFORM << 32;
    }
    // /transform-status-only sets status but leaves headers and body
    // alone. The merge contract should override the origin status and
    // preserve the origin headers and body.
    if bytes_eq(path, b"/transform-status-only") {
        resp_set_status(503);
        return ACTION_TRANSFORM << 32;
    }

    // ----- Request introspection -----
    if bytes_eq(path, b"/method") {
        let m = read_ptrlen(req_method()).unwrap_or(b"");
        respond_with(m);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/url") {
        respond_with(url);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/header") {
        let (np, nl) = write_str(0, b"X-Echo");
        let v = read_ptrlen(req_header_get(np, nl)).unwrap_or(b"");
        respond_with(v);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/body") {
        let b = read_ptrlen(req_body()).unwrap_or(b"");
        respond_with(b);
        return ACTION_RESPOND << 32;
    }

    // ----- Logging -----
    if bytes_eq(path, b"/log") {
        let (p, l) = write_str(0, b"info-msg");
        log_info(p, l);
        let (p, l) = write_str(64, b"warn-msg");
        log_warn(p, l);
        let (p, l) = write_str(128, b"error-msg");
        log_error(p, l);
        respond_with(b"logged");
        return ACTION_RESPOND << 32;
    }

    // ----- Spark -----
    if bytes_eq(path, b"/spark-set") {
        let (kp, kl) = write_str(0, b"sk1");
        let (vp, vl) = write_str(64, b"sv1");
        let rc = spark_set(kp, kl, vp, vl, 60);
        if rc == 0 {
            respond_with(b"set-ok");
        } else {
            respond_with(b"set-err");
        }
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/spark-get") {
        let (kp, kl) = write_str(0, b"sk1");
        let res = read_ptrlen(spark_get(kp, kl)).unwrap_or(b"");
        // The first 4 bytes are TTL (LE u32), the rest is the value.
        if res.len() >= 4 {
            respond_with(&res[4..]);
        } else {
            respond_with(b"miss");
        }
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/spark-delete") {
        let (kp, kl) = write_str(0, b"sk1");
        spark_delete(kp, kl);
        respond_with(b"deleted");
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/spark-list") {
        let res = read_ptrlen(spark_list()).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/spark-bad-key") {
        // Use a key with invalid characters.
        let (kp, kl) = write_str(0, b"bad key!");
        let (vp, vl) = write_str(64, b"x");
        let rc = spark_set(kp, kl, vp, vl, 60);
        // Respond with a single byte == status code so the test can decode.
        let buf = [(rc as u8) + b'0'];
        respond_with(&buf);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/spark-no-cap") {
        let (kp, kl) = write_str(0, b"k");
        let (vp, vl) = write_str(64, b"v");
        let rc = spark_set(kp, kl, vp, vl, 60);
        let buf = [(rc as u8) + b'0'];
        respond_with(&buf);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/spark-write-flood") {
        // Issue many writes to exceed write limit. We loop attempting up to 200,
        // then report whether we got rate-limited.
        let mut last: i32 = 0;
        let mut i = 0;
        while i < 200 {
            // Vary the key per write so we don't depend on idempotency.
            let key = [b'k', (b'0' + (i % 10) as u8), (b'0' + ((i / 10) % 10) as u8)];
            let (kp, kl) = write_str(0, &key);
            let (vp, vl) = write_str(64, b"x");
            last = spark_set(kp, kl, vp, vl, 60);
            if last != 0 { break; }
            i += 1;
        }
        let buf = [(last as u8) + b'0'];
        respond_with(&buf);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/spark-pull") {
        let (np, nl) = write_str(0, b"other-node");
        let (kp, kl) = write_str(64, b"[\"sk1\"]");
        let rc = spark_pull(np, nl, kp, kl);
        encode_signed_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // ----- Plasma -----
    if bytes_eq(path, b"/plasma-set") {
        let (kp, kl) = write_str(0, b"pk1");
        let (vp, vl) = write_str(64, b"pv1");
        let rc = plasma_set(kp, kl, vp, vl);
        if rc == 0 { respond_with(b"set-ok"); } else { respond_with(b"set-err"); }
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/plasma-get") {
        let (kp, kl) = write_str(0, b"pk1");
        let res = read_ptrlen(plasma_get(kp, kl)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/plasma-delete") {
        let (kp, kl) = write_str(0, b"pk1");
        let rc = plasma_delete(kp, kl);
        if rc == 0 { respond_with(b"del-ok"); } else { respond_with(b"del-err"); }
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/plasma-list") {
        let res = read_ptrlen(plasma_list()).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/plasma-inc") {
        let (kp, kl) = write_str(0, b"counter");
        let res = read_ptrlen(plasma_increment(kp, kl, 7)).unwrap_or(b"");
        // result is 8 bytes LE int64 — convert to ASCII so the test can read it.
        if res.len() >= 8 {
            let mut v: u64 = 0;
            for i in 0..8 {
                v |= (res[i] as u64) << (8 * i);
            }
            let mut buf = [b'?'; 20];
            let mut idx = buf.len();
            let mut n = v;
            if n == 0 { idx -= 1; buf[idx] = b'0'; }
            else { while n > 0 { idx -= 1; buf[idx] = b'0' + (n % 10) as u8; n /= 10; } }
            respond_with(&buf[idx..]);
        } else {
            respond_with(b"empty");
        }
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/plasma-dec") {
        let (kp, kl) = write_str(0, b"counter");
        let res = read_ptrlen(plasma_decrement(kp, kl, 3)).unwrap_or(b"");
        if res.len() >= 8 {
            let mut v: i64 = 0;
            for i in 0..8 {
                v |= (res[i] as i64) << (8 * i);
            }
            let mut buf = [b'?'; 20];
            let mut idx = buf.len();
            let neg = v < 0;
            let mut n: u64 = if neg { (-v) as u64 } else { v as u64 };
            if n == 0 { idx -= 1; buf[idx] = b'0'; }
            else { while n > 0 { idx -= 1; buf[idx] = b'0' + (n % 10) as u8; n /= 10; } }
            if neg { idx -= 1; buf[idx] = b'-'; }
            respond_with(&buf[idx..]);
        } else {
            respond_with(b"empty");
        }
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/plasma-no-cap") {
        let (kp, kl) = write_str(0, b"x");
        let (vp, vl) = write_str(64, b"y");
        let rc = plasma_set(kp, kl, vp, vl);
        let buf = [(rc as u8) + b'0'];
        respond_with(&buf);
        return ACTION_RESPOND << 32;
    }

    // ----- Secrets -----
    if bytes_eq(path, b"/secret-get") {
        let (kp, kl) = write_str(0, b"api-key");
        let res = read_ptrlen(secret_get(kp, kl)).unwrap_or(b"DENIED");
        if res.is_empty() { respond_with(b"DENIED"); } else { respond_with(res); }
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/secret-denied") {
        let (kp, kl) = write_str(0, b"forbidden");
        let res = read_ptrlen(secret_get(kp, kl)).unwrap_or(b"");
        if res.is_empty() { respond_with(b"DENIED"); } else { respond_with(res); }
        return ACTION_RESPOND << 32;
    }

    // ----- Snowflake -----
    if bytes_eq(path, b"/snowflake") {
        let res = read_ptrlen(snowflake_id()).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }

    // ----- Edge ops: crypto -----
    if bytes_eq(path, b"/crypto-hash") {
        let args = b"{\"algorithm\":\"sha256\",\"input\":\"hello\"}";
        let (p, l) = write_str(0, args);
        let res = read_ptrlen(crypto_hash(p, l)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/crypto-hmac") {
        let args = b"{\"secret_key\":\"hmac-secret\",\"input\":\"hello\"}";
        let (p, l) = write_str(0, args);
        let res = read_ptrlen(crypto_hmac(p, l)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/crypto-jwt") {
        let args = b"{\"algorithm\":\"HS256\",\"secret_key\":\"jwt-secret\",\"claims\":{\"sub\":\"user1\"}}";
        let (p, l) = write_str(0, args);
        let res = read_ptrlen(crypto_sign_jwt(p, l)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/crypto-aes-encrypt") {
        let args = b"{\"secret_key\":\"aes-key\",\"input\":\"plaintext\"}";
        let (p, l) = write_str(0, args);
        let res = read_ptrlen(crypto_encrypt_aes(p, l)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/crypto-random") {
        let res = read_ptrlen(crypto_random_bytes(16)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }

    // ----- Edge ops: encoding -----
    if bytes_eq(path, b"/enc-base64") {
        let (p, l) = write_str(0, b"hello");
        let res = read_ptrlen(encoding_base64_encode(p, l)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/enc-hex") {
        let (p, l) = write_str(0, b"abc");
        let res = read_ptrlen(encoding_hex_encode(p, l)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/enc-url") {
        let (p, l) = write_str(0, b"hello world");
        let res = read_ptrlen(encoding_url_encode(p, l)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/enc-base64-decode") {
        let (p, l) = write_str(0, b"aGVsbG8=");
        let res = read_ptrlen(encoding_base64_decode(p, l)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/enc-hex-decode") {
        let (p, l) = write_str(0, b"616263");
        let res = read_ptrlen(encoding_hex_decode(p, l)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/enc-url-decode") {
        let (p, l) = write_str(0, b"hello%20world");
        let res = read_ptrlen(encoding_url_decode(p, l)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }

    // ----- Edge ops: IDs -----
    if bytes_eq(path, b"/id-uuid") {
        let args = b"{\"version\":\"v4\"}";
        let (p, l) = write_str(0, args);
        let res = read_ptrlen(id_uuid(p, l)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/id-ulid") {
        let res = read_ptrlen(id_ulid()).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/id-nanoid") {
        let res = read_ptrlen(id_nanoid(21)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/id-ksuid") {
        let res = read_ptrlen(id_ksuid()).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }
    if bytes_eq(path, b"/id-snowflake") {
        let res = read_ptrlen(id_snowflake()).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }

    // ----- Edge ops: timestamp -----
    if bytes_eq(path, b"/timestamp") {
        let args = b"{\"format\":\"unix\"}";
        let (p, l) = write_str(0, args);
        let res = read_ptrlen(timestamp(p, l)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }

    // ----- Beam fetch -----
    if bytes_eq(path, b"/beam-fetch") {
        let target = b"http://example.test/api";
        let (up, ul) = write_str(0, target);
        let opts = b"{\"method\":\"GET\"}";
        let (op, ol) = write_str(128, opts);
        let res = read_ptrlen(beam_fetch(up, ul, op, ol)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }

    // ----- Edge cases for coverage -----

    // Spark: oversize value triggers sparkErrTooLarge.
    if bytes_eq(path, b"/spark-too-big") {
        let (kp, kl) = write_str(0, b"big");
        // 4096 bytes which is bigger than test fixture's value limit of 64 bytes.
        let big = [b'x'; 4096];
        let (vp, vl) = write_str(64, &big);
        let rc = spark_set(kp, kl, vp, vl, 60);
        let buf = [(rc as u8) + b'0'];
        respond_with(&buf);
        return ACTION_RESPOND << 32;
    }

    // Spark: invalid TTL triggers sparkErrInvalidTTL via the store layer.
    if bytes_eq(path, b"/spark-invalid-ttl") {
        let (kp, kl) = write_str(0, b"k");
        let (vp, vl) = write_str(64, b"v");
        // ttl=0 is below the spark store min and will be rejected.
        let rc = spark_set(kp, kl, vp, vl, 0);
        let buf = [(rc as u8) + b'0'];
        respond_with(&buf);
        return ACTION_RESPOND << 32;
    }

    // Spark: get with bad key.
    if bytes_eq(path, b"/spark-get-bad-key") {
        let (kp, kl) = write_str(0, b"bad key!");
        let res = read_ptrlen(spark_get(kp, kl)).unwrap_or(b"miss");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }

    // Spark: delete with bad key (no-op, should still respond).
    if bytes_eq(path, b"/spark-delete-bad-key") {
        let (kp, kl) = write_str(0, b"bad key!");
        spark_delete(kp, kl);
        respond_with(b"deleted");
        return ACTION_RESPOND << 32;
    }

    // Spark: delete with no capability (silent no-op).
    if bytes_eq(path, b"/spark-delete-no-cap") {
        let (kp, kl) = write_str(0, b"k");
        spark_delete(kp, kl);
        respond_with(b"deleted");
        return ACTION_RESPOND << 32;
    }

    // Spark: pull with bad key list.
    if bytes_eq(path, b"/spark-pull-bad-keys") {
        let (np, nl) = write_str(0, b"other-node");
        let (kp, kl) = write_str(64, b"[\"bad key!\"]");
        let rc = spark_pull(np, nl, kp, kl);
        encode_signed_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // Spark: pull with empty key list (returns 0).
    if bytes_eq(path, b"/spark-pull-empty") {
        let (np, nl) = write_str(0, b"other-node");
        let (kp, kl) = write_str(64, b"[]");
        let rc = spark_pull(np, nl, kp, kl);
        encode_signed_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // Spark: pull with self node id (should fail with bad key).
    if bytes_eq(path, b"/spark-pull-self") {
        let (np, nl) = write_str(0, b"edge-test");
        let (kp, kl) = write_str(64, b"[\"sk1\"]");
        let rc = spark_pull(np, nl, kp, kl);
        encode_signed_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // Spark: pull with unknown registry (no addr).
    if bytes_eq(path, b"/spark-pull-unknown") {
        let (np, nl) = write_str(0, b"unknown-node");
        let (kp, kl) = write_str(64, b"[\"sk1\"]");
        let rc = spark_pull(np, nl, kp, kl);
        encode_signed_i32(rc);
        return ACTION_RESPOND << 32;
    }

    // Plasma: oversized value.
    if bytes_eq(path, b"/plasma-too-big") {
        let (kp, kl) = write_str(0, b"big");
        let big = [b'x'; 4096];
        let (vp, vl) = write_str(64, &big);
        let rc = plasma_set(kp, kl, vp, vl);
        let buf = [(rc as u8) + b'0'];
        respond_with(&buf);
        return ACTION_RESPOND << 32;
    }

    // Plasma: bad key.
    if bytes_eq(path, b"/plasma-bad-key") {
        let (kp, kl) = write_str(0, b"bad key!");
        let (vp, vl) = write_str(64, b"v");
        let rc = plasma_set(kp, kl, vp, vl);
        let buf = [(rc as u8) + b'0'];
        respond_with(&buf);
        return ACTION_RESPOND << 32;
    }

    // Plasma: delete with bad key.
    if bytes_eq(path, b"/plasma-delete-bad-key") {
        let (kp, kl) = write_str(0, b"bad key!");
        let rc = plasma_delete(kp, kl);
        let buf = [(rc as u8) + b'0'];
        respond_with(&buf);
        return ACTION_RESPOND << 32;
    }

    // Plasma: delete no cap.
    if bytes_eq(path, b"/plasma-delete-no-cap") {
        let (kp, kl) = write_str(0, b"k");
        let rc = plasma_delete(kp, kl);
        let buf = [(rc as u8) + b'0'];
        respond_with(&buf);
        return ACTION_RESPOND << 32;
    }

    // Plasma: increment with bad key.
    if bytes_eq(path, b"/plasma-inc-bad-key") {
        let (kp, kl) = write_str(0, b"bad key!");
        match read_ptrlen(plasma_increment(kp, kl, 1)) {
            Some(_) => respond_with(b"hit"),
            None => respond_with(b"miss"),
        }
        return ACTION_RESPOND << 32;
    }

    // Plasma: decrement no cap.
    if bytes_eq(path, b"/plasma-dec-no-cap") {
        let (kp, kl) = write_str(0, b"k");
        match read_ptrlen(plasma_decrement(kp, kl, 1)) {
            Some(_) => respond_with(b"hit"),
            None => respond_with(b"miss"),
        }
        return ACTION_RESPOND << 32;
    }

    // Plasma: get bad key.
    if bytes_eq(path, b"/plasma-get-bad-key") {
        let (kp, kl) = write_str(0, b"bad key!");
        match read_ptrlen(plasma_get(kp, kl)) {
            Some(b) if !b.is_empty() => respond_with(b),
            _ => respond_with(b"miss"),
        }
        return ACTION_RESPOND << 32;
    }

    // Crypto random with negative length triggers default.
    if bytes_eq(path, b"/crypto-random-default") {
        let res = read_ptrlen(crypto_random_bytes(0)).unwrap_or(b"");
        if res.is_empty() { respond_with(b"empty"); } else { respond_with(b"got") }
        return ACTION_RESPOND << 32;
    }

    // Crypto random with too-large length capped to 256.
    if bytes_eq(path, b"/crypto-random-cap") {
        let res = read_ptrlen(crypto_random_bytes(99999)).unwrap_or(b"");
        if res.is_empty() { respond_with(b"empty"); } else { respond_with(b"got") }
        return ACTION_RESPOND << 32;
    }

    // Crypto AES decrypt — round trip with the encrypt result is too brittle
    // to test deterministically; instead pass a malformed input to exercise
    // the decode-error branch.
    if bytes_eq(path, b"/crypto-aes-decrypt-bad") {
        let args = b"{\"secret_key\":\"aes-key\",\"input\":\"!!!notbase64!!!\"}";
        let (p, l) = write_str(0, args);
        let res = read_ptrlen(crypto_decrypt_aes(p, l)).unwrap_or(b"");
        if res.is_empty() { respond_with(b"empty"); } else { respond_with(b"hit"); }
        return ACTION_RESPOND << 32;
    }

    // ID: nanoid with explicit length.
    if bytes_eq(path, b"/id-nanoid-len") {
        let res = read_ptrlen(id_nanoid(8)).unwrap_or(b"");
        respond_with(res);
        return ACTION_RESPOND << 32;
    }

    // ----- Catch-all -----
    if starts_with(path, b"/spark-noop") {
        // Drive a single read that should miss.
        let (kp, kl) = write_str(0, b"missing-key");
        let _ = spark_get(kp, kl);
        respond_with(b"noop");
        return ACTION_RESPOND << 32;
    }

    // Default: echo path
    respond_with(path);
    ACTION_RESPOND << 32
}

// ----- Coverage helper: call every host function once unconditionally -----
//
// Used by Go tests to drive every host function in a single Wasm invocation.
// Each call uses simple, valid arguments. The Go test runs this twice:
// once with the InvocationContext attached (to hit happy branches) and
// once without (to hit the `ic == nil` early-return branch in every host fn).

#[no_mangle]
pub extern "C" fn drive_all_hosts() {
    unsafe {
        // Request introspection
        let _ = req_method();
        let _ = req_url();
        let (np, nl) = write_str(0, b"X-Echo");
        let _ = req_header_get(np, nl);
        let _ = req_body();

        // Response writers
        resp_set_status(204);
        let (vp, vl) = write_str(64, b"hi");
        resp_header_set(np, nl, vp, vl);
        resp_body_set(vp, vl);

        // Logging
        let (p, l) = write_str(128, b"drive-msg");
        log_info(p, l);
        log_warn(p, l);
        log_error(p, l);

        // Crypto: hash works without secrets
        let args = b"{\"algorithm\":\"sha256\",\"input\":\"x\"}";
        let (p, l) = write_str(192, args);
        let _ = crypto_hash(p, l);

        // HMAC, JWT, AES — drive even though they'll fail without secrets,
        // exercising the resolveSecret error branch.
        let args = b"{\"secret_key\":\"hmac-secret\",\"input\":\"x\"}";
        let (p, l) = write_str(256, args);
        let _ = crypto_hmac(p, l);
        let args = b"{\"algorithm\":\"HS256\",\"secret_key\":\"jwt-secret\",\"claims\":{\"k\":\"v\"}}";
        let (p, l) = write_str(320, args);
        let _ = crypto_sign_jwt(p, l);
        let args = b"{\"secret_key\":\"aes-key\",\"input\":\"x\"}";
        let (p, l) = write_str(512, args);
        let _ = crypto_encrypt_aes(p, l);
        let _ = crypto_decrypt_aes(p, l);

        let _ = crypto_random_bytes(8);

        // Encoding
        let (p, l) = write_str(640, b"hi");
        let _ = encoding_base64_encode(p, l);
        let _ = encoding_hex_encode(p, l);
        let _ = encoding_url_encode(p, l);
        let (p, l) = write_str(704, b"aGk=");
        let _ = encoding_base64_decode(p, l);
        let (p, l) = write_str(768, b"6869");
        let _ = encoding_hex_decode(p, l);
        let (p, l) = write_str(832, b"hi%20");
        let _ = encoding_url_decode(p, l);

        // IDs
        let args = b"{\"version\":\"v4\"}";
        let (p, l) = write_str(896, args);
        let _ = id_uuid(p, l);
        let _ = id_ulid();
        let _ = id_nanoid(8);
        let _ = id_ksuid();
        let _ = id_snowflake();

        // Timestamp
        let args = b"{\"format\":\"unix\"}";
        let (p, l) = write_str(960, args);
        let _ = timestamp(p, l);

        // Spark — drive even with no capability or no store
        let (kp, kl) = write_str(1024, b"drk");
        let (vp, vl) = write_str(1088, b"drv");
        let _ = spark_set(kp, kl, vp, vl, 60);
        let _ = spark_get(kp, kl);
        spark_delete(kp, kl);
        let _ = spark_list();
        let (np2, nl2) = write_str(1152, b"other-node");
        let (kj, klj) = write_str(1216, b"[\"drk\"]");
        let _ = spark_pull(np2, nl2, kj, klj);

        // Plasma
        let _ = plasma_set(kp, kl, vp, vl);
        let _ = plasma_get(kp, kl);
        let _ = plasma_delete(kp, kl);
        let _ = plasma_increment(kp, kl, 1);
        let _ = plasma_decrement(kp, kl, 1);
        let _ = plasma_list();

        // Secrets and snowflake
        let (sk, skl) = write_str(1280, b"api-key");
        let _ = secret_get(sk, skl);
        let _ = snowflake_id();

        // Beam (will fail SSRF / scheme checks but still exercises the closure)
        let (up, ul) = write_str(1344, b"https://example.test/");
        let opts = b"{\"method\":\"GET\"}";
        let (op, ol) = write_str(1408, opts);
        let _ = beam_fetch(up, ul, op, ol);

        // WebSocket host fns (no-op without WS context)
        let _ = ws_send(p, l);
        ws_close_conn(1000);
        let _ = ws_conn_id();
        let _ = ws_event_type();
        let _ = ws_event_data();
        let _ = ws_close_code();
    }
}

// ----- Coverage helper: drive host fns with garbage ptr/len -----
//
// Each call passes a ptr near the top of the addressable u32 range with a
// non-zero length, forcing readFromGuest's bounds check to fail. This hits
// the `if err != nil { ... }` error branch in every host function.

#[no_mangle]
pub extern "C" fn drive_bad_ptrs() {
    unsafe {
        let bad_ptr: i32 = 0x7fff_ffff;
        let bad_len: i32 = 256;
        let _ = req_header_get(bad_ptr, bad_len);
        resp_header_set(bad_ptr, bad_len, bad_ptr, bad_len);
        resp_body_set(bad_ptr, bad_len);
        let _ = beam_fetch(bad_ptr, bad_len, bad_ptr, bad_len);
        log_info(bad_ptr, bad_len);
        log_warn(bad_ptr, bad_len);
        log_error(bad_ptr, bad_len);

        // Edge ops with bad arg ptrs
        let _ = crypto_hash(bad_ptr, bad_len);
        let _ = crypto_hmac(bad_ptr, bad_len);
        let _ = crypto_sign_jwt(bad_ptr, bad_len);
        let _ = crypto_encrypt_aes(bad_ptr, bad_len);
        let _ = crypto_decrypt_aes(bad_ptr, bad_len);
        let _ = encoding_base64_encode(bad_ptr, bad_len);
        let _ = encoding_base64_decode(bad_ptr, bad_len);
        let _ = encoding_hex_encode(bad_ptr, bad_len);
        let _ = encoding_hex_decode(bad_ptr, bad_len);
        let _ = encoding_url_encode(bad_ptr, bad_len);
        let _ = encoding_url_decode(bad_ptr, bad_len);
        let _ = id_uuid(bad_ptr, bad_len);
        let _ = id_nanoid(0); // 0 → length defaults
        let _ = timestamp(bad_ptr, bad_len);

        // KV ops
        let _ = spark_get(bad_ptr, bad_len);
        let _ = spark_set(bad_ptr, bad_len, bad_ptr, bad_len, 60);
        spark_delete(bad_ptr, bad_len);
        let _ = spark_pull(bad_ptr, bad_len, bad_ptr, bad_len);
        let _ = plasma_get(bad_ptr, bad_len);
        let _ = plasma_set(bad_ptr, bad_len, bad_ptr, bad_len);
        let _ = plasma_delete(bad_ptr, bad_len);
        let _ = plasma_increment(bad_ptr, bad_len, 1);
        let _ = plasma_decrement(bad_ptr, bad_len, 1);
        let _ = secret_get(bad_ptr, bad_len);

        // WebSocket
        let _ = ws_send(bad_ptr, bad_len);
        // ws_send with length exceeding maxWsMessageBytes (65536) — hits the
        // too-large branch before any memory read.
        let _ = ws_send(0, 100000);
    }
}

// ----- Coverage helper: oversized JSON for edge ops error branch -----
//
// edgeops Hash, HMAC, etc. fail on unknown algorithm strings. This drives
// each through with valid args but the cfg may have no secrets configured —
// exercising the resolveSecret error branch.

#[no_mangle]
pub extern "C" fn drive_ws_send_oversize() {
    unsafe {
        // len > maxWsMessageBytes (65536) — hits the too-large branch.
        let _ = ws_send(0, 100000);
    }
}

#[no_mangle]
pub extern "C" fn drive_unknown_algo() {
    unsafe {
        let args = b"{\"algorithm\":\"unknown\",\"input\":\"x\"}";
        let (p, l) = write_str(0, args);
        let _ = crypto_hash(p, l);
        let args = b"{\"version\":\"unknown\"}";
        let (p, l) = write_str(64, args);
        let _ = id_uuid(p, l);
    }
}

// ----- WebSocket entry points -----
//
// The host's WS dispatcher invokes ws_open / ws_message / ws_close
// directly. We exercise the WS-specific host functions here.

#[no_mangle]
pub extern "C" fn ws_open() {
    unsafe {
        let id = read_ptrlen(ws_conn_id()).unwrap_or(b"");
        let _ = read_ptrlen(ws_event_type()); // exercise getter

        // Capture the upgrade-request context (Bug 1 regression coverage):
        // these came from the InvocationContext, which now must be populated
        // from the WS upgrade *http.Request. Empty values would mean the
        // host plumbing dropped them on the floor.
        let method = read_ptrlen(req_method()).unwrap_or(b"");
        let url = read_ptrlen(req_url()).unwrap_or(b"");
        let (np, nl) = write_str(2048, b"X-Test");
        let hdr = read_ptrlen(req_header_get(np, nl)).unwrap_or(b"");

        // Build "open:<id>|m=<method>|u=<url>|h=<x-test>" — existing tests
        // only check the "open:" prefix so the extended format is backward
        // compatible.
        let mut buf = [0u8; 512];
        let mut n = 0;
        let push = |dst: &mut [u8; 512], cur: &mut usize, src: &[u8]| {
            for i in 0..src.len() {
                if *cur >= dst.len() { break; }
                dst[*cur] = src[i];
                *cur += 1;
            }
        };
        push(&mut buf, &mut n, b"open:");
        push(&mut buf, &mut n, id);
        push(&mut buf, &mut n, b"|m=");
        push(&mut buf, &mut n, method);
        push(&mut buf, &mut n, b"|u=");
        push(&mut buf, &mut n, url);
        push(&mut buf, &mut n, b"|h=");
        push(&mut buf, &mut n, hdr);

        let (p, l) = write_str(0, &buf[..n]);
        let _ = ws_send(p, l);
    }
}

#[no_mangle]
pub extern "C" fn ws_message() {
    unsafe {
        let _ = read_ptrlen(ws_event_type());
        let data = read_ptrlen(ws_event_data()).unwrap_or(b"");
        let mut buf = [0u8; 256];
        let prefix = b"echo:";
        let mut n = 0;
        for i in 0..prefix.len() { buf[n] = prefix[i]; n += 1; }
        for i in 0..data.len().min(buf.len() - n) { buf[n] = data[i]; n += 1; }
        let (p, l) = write_str(0, &buf[..n]);
        let _ = ws_send(p, l);
    }
}

#[no_mangle]
pub extern "C" fn ws_close() {
    unsafe {
        let code = ws_close_code();
        let _ = code; // observed
        let msg = b"closed";
        let (p, l) = write_str(0, msg);
        log_info(p, l);
    }
}
