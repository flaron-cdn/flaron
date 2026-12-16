;; storage_fixture.wat
;;
;; Tiny WebAssembly fixture used by hostapi_storage_test.go to drive each
;; v1.0 Quasar storage host function from inside a guest module. wazero
;; v1.11.0 forbids calling host module exports directly from Go code, so
;; we instantiate this fixture against the flaron/v1 host module and call
;; its drive_* exports to exercise the stubs end-to-end.
;;
;; Build:
;;   wat2wasm storage_fixture.wat -o storage_fixture.wasm
;;
;; The wasm output is checked into testdata/ — the build is reproducible
;; from a single hand-written source file with the WABT toolchain.

(module
  (import "flaron/v1" "storage_get"
    (func $storage_get (param i32 i32 i32 i32) (result i64)))
  (import "flaron/v1" "storage_put"
    (func $storage_put (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "flaron/v1" "storage_delete"
    (func $storage_delete (param i32 i32 i32 i32) (result i32)))
  (import "flaron/v1" "storage_list"
    (func $storage_list (param i32 i32 i32 i32 i32 i32 i32) (result i64)))
  (import "flaron/v1" "storage_head"
    (func $storage_head (param i32 i32 i32 i32) (result i64)))
  (import "flaron/v1" "storage_last_error"
    (func $storage_last_error (result i32)))

  (memory (export "memory") 1)

  (func (export "drive_storage_get") (result i64)
    (call $storage_get (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))

  (func (export "drive_storage_put") (result i32)
    (call $storage_put
      (i32.const 0) (i32.const 0)
      (i32.const 0) (i32.const 0)
      (i32.const 0) (i32.const 0)
      (i32.const 0) (i32.const 0)))

  (func (export "drive_storage_delete") (result i32)
    (call $storage_delete (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))

  (func (export "drive_storage_list") (result i64)
    (call $storage_list
      (i32.const 0) (i32.const 0)
      (i32.const 0) (i32.const 0)
      (i32.const 0) (i32.const 0)
      (i32.const 0)))

  (func (export "drive_storage_head") (result i64)
    (call $storage_head (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))

  (func (export "drive_storage_last_error") (result i32)
    (call $storage_last_error))
)
