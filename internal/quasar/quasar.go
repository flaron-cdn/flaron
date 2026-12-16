// Package quasar implements the Quasar distributed object storage engine.
// It is organized into sub-packages:
//
//   - control: Raft-backed bucket lifecycle management
//   - store:   Local bbolt metadata index and blob layout
//   - repl:    Cross-node replication coordinator
//   - repair:  Background integrity checker and self-healing daemon
//   - backend: Pluggable storage backends (internal, WebDAV, S3-compatible)
//   - dav:     WebDAV protocol handler for bucket access
package quasar
