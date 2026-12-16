;; pipeline_hook_fixture.wat
;;
;; Tiny WebAssembly fixture used by hostapi_pipeline_test.go to drive the
;; register_response_hook and register_response_body_hook host functions
;; from inside a guest module. wazero v1.11.0 forbids calling host module
;; exports directly from Go code, so we need a guest fixture as the entry
;; point for every host-function-under-test.
;;
;; Build:
;;   cd internal/corona/testdata && wat2wasm pipeline_hook_fixture.wat -o pipeline_hook_fixture.wasm
;;
;; Memory layout (all offsets are fixed literals the exports pass to host fns):
;;   0x000  "body-hook"    (9 bytes)  hook name for body hook
;;   0x010  "header-hook"  (11 bytes) hook name for header hook
;;   0x020  "my_callback"  (11 bytes) wasm export name referenced by body hook
;;   0x040  "X-Test"       (6 bytes)  header name
;;   0x050  "present"      (7 bytes)  header value
;;   0x060  "X-Flaron-Bad" (12 bytes) forbidden header name
;;   0x080  "Bad\r\nValue" (10 bytes) forbidden header value (contains CRLF)
;;   0x0A0  "bad name!"    (9 bytes)  header name with non-token chars
;;   0x0C0  "missing"      (7 bytes)  export name that does not exist
;;   0x0E0  "replacement"  (11 bytes) body bytes the in-hook write uses

(module
  (import "flaron/v1" "register_response_hook"
    (func $register_response_hook
      (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "flaron/v1" "register_response_body_hook"
    (func $register_response_body_hook
      (param i32 i32 i32 i32 i32) (result i32)))
  (import "flaron/v1" "resp_set_status"
    (func $resp_set_status (param i32)))
  (import "flaron/v1" "resp_header_set"
    (func $resp_header_set (param i32 i32 i32 i32)))
  (import "flaron/v1" "resp_body_set"
    (func $resp_body_set (param i32 i32)))
  (import "flaron/v1" "resp_body_get"
    (func $resp_body_get (result i64)))

  (memory (export "memory") 1)

  ;; Data segments for string literals.
  (data (i32.const 0x000) "body-hook")
  (data (i32.const 0x010) "header-hook")
  (data (i32.const 0x020) "my_callback")
  (data (i32.const 0x040) "X-Test")
  (data (i32.const 0x050) "present")
  (data (i32.const 0x060) "X-Flaron-Bad")
  (data (i32.const 0x080) "Bad\0d\0aValue")
  (data (i32.const 0x0A0) "bad name!")
  (data (i32.const 0x0C0) "missing")
  (data (i32.const 0x0E0) "replacement")

  ;; register_response_body_hook with good args — returns the host's i32 code.
  (func (export "drive_register_body_hook") (param $priority i32) (result i32)
    (call $register_response_body_hook
      (i32.const 0x000) (i32.const 9)       ;; name
      (local.get $priority)                 ;; priority
      (i32.const 0x020) (i32.const 11)))    ;; export = "my_callback"

  ;; register_response_body_hook with a non-existent export.
  (func (export "drive_register_body_hook_missing_export") (result i32)
    (call $register_response_body_hook
      (i32.const 0x000) (i32.const 9)
      (i32.const 60)
      (i32.const 0x0C0) (i32.const 7)))

  ;; register_response_body_hook with an empty name — must return hookErrName.
  (func (export "drive_register_body_hook_empty_name") (result i32)
    (call $register_response_body_hook
      (i32.const 0x000) (i32.const 0)
      (i32.const 60)
      (i32.const 0x020) (i32.const 11)))

  ;; register_response_body_hook with empty export name — must be rejected.
  (func (export "drive_register_body_hook_empty_export") (result i32)
    (call $register_response_body_hook
      (i32.const 0x000) (i32.const 9)
      (i32.const 60)
      (i32.const 0x020) (i32.const 0)))

  ;; register_response_hook (headers variant) with good args.
  (func (export "drive_register_header_hook") (param $priority i32) (result i32)
    (call $register_response_hook
      (i32.const 0x010) (i32.const 11)      ;; name
      (local.get $priority)                 ;; priority
      (i32.const 0x040) (i32.const 6)       ;; header name = "X-Test"
      (i32.const 0x050) (i32.const 7)))     ;; header value = "present"

  ;; register_response_hook with the X-Flaron- reserved prefix.
  (func (export "drive_register_header_hook_reserved") (result i32)
    (call $register_response_hook
      (i32.const 0x010) (i32.const 11)
      (i32.const 60)
      (i32.const 0x060) (i32.const 12)      ;; header name = "X-Flaron-Bad"
      (i32.const 0x050) (i32.const 7)))

  ;; register_response_hook with a CRLF-contaminated value.
  (func (export "drive_register_header_hook_bad_value") (result i32)
    (call $register_response_hook
      (i32.const 0x010) (i32.const 11)
      (i32.const 60)
      (i32.const 0x040) (i32.const 6)
      (i32.const 0x080) (i32.const 10)))    ;; "Bad\r\nValue"

  ;; register_response_hook with a non-token header name.
  (func (export "drive_register_header_hook_bad_name") (result i32)
    (call $register_response_hook
      (i32.const 0x010) (i32.const 11)
      (i32.const 60)
      (i32.const 0x0A0) (i32.const 9)       ;; "bad name!"
      (i32.const 0x050) (i32.const 7)))

  ;; Body hook callback invoked by the host via ExportedFunction.Call.
  ;; Rewrites the status, sets a header, and replaces the body.
  (func (export "my_callback")
    (call $resp_set_status (i32.const 204))
    (call $resp_header_set
      (i32.const 0x040) (i32.const 6)
      (i32.const 0x050) (i32.const 7))
    (call $resp_body_set
      (i32.const 0x0E0) (i32.const 11)))

  ;; Callback variant that just reads the current body and returns its
  ;; encoded (ptr,len) pair so tests can verify resp_body_get routing.
  (func (export "my_body_reader") (result i64)
    (call $resp_body_get))

  ;; handle_response is the transform-mode entry point. DispatchTransform
  ;; auto-registers a body hook that calls this export at drain time.
  ;; The implementation here mirrors my_callback: flip the status, set a
  ;; header, and rewrite the body.
  (func (export "handle_response")
    (call $resp_set_status (i32.const 203))
    (call $resp_header_set
      (i32.const 0x040) (i32.const 6)
      (i32.const 0x050) (i32.const 7))
    (call $resp_body_set
      (i32.const 0x0E0) (i32.const 11)))
)
