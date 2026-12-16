package store

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// ComputeManifestHash returns the deterministic SHA-256 hash for a list
// of NebulaFile entries, per working/design/nebula-storage.md section 5.2.
//
// The hash is computed over a stable serialization of the file list:
//
//	for each file (sorted by request_path ascending):
//	    request_path + "\n" +
//	    content_hash + "\n" +
//	    size as decimal + "\n" +
//	    content_type + "\n" +
//	    content_encoding + "\n"
//
// This formulation is intentionally independent of protobuf serialization
// so different protobuf library versions always agree. It also excludes
// the metadata fields (deployed_at, deployed_by, version_tag) so an
// identical tree of files always produces the same hash, which gives us
// idempotent deploys and free dedup across sites.
//
// The input slice is not mutated; the function copies pointers into a
// local sortable view before sorting.
func ComputeManifestHash(files []*pb.NebulaFile) string {
	if len(files) == 0 {
		empty := sha256.Sum256(nil)
		return hex.EncodeToString(empty[:])
	}

	sorted := make([]*pb.NebulaFile, len(files))
	copy(sorted, files)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].RequestPath < sorted[j].RequestPath
	})

	h := sha256.New()
	for _, f := range sorted {
		h.Write([]byte(f.RequestPath))
		h.Write([]byte{'\n'})
		h.Write([]byte(f.ContentHash))
		h.Write([]byte{'\n'})
		h.Write([]byte(strconv.FormatInt(f.Size, 10)))
		h.Write([]byte{'\n'})
		h.Write([]byte(f.ContentType))
		h.Write([]byte{'\n'})
		h.Write([]byte(f.ContentEncoding))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// SortFiles arranges files by request_path ascending, in place. Required
// before serializing a NebulaDeployment so the wire form is deterministic.
func SortFiles(files []*pb.NebulaFile) {
	sort.Slice(files, func(i, j int) bool {
		return files[i].RequestPath < files[j].RequestPath
	})
}

// ContentHashOf returns the lowercase hex SHA-256 of a byte slice. Used
// by tests and small in-memory paths; production blob writes hash via
// io.MultiWriter inside Put for streaming-friendly behaviour.
func ContentHashOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
