package pb

import (
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// MarshalBucketConfig encodes a BucketConfig as proto wire format bytes.
func MarshalBucketConfig(bc *BucketConfig) ([]byte, error) {
	if bc == nil {
		return nil, nil
	}
	return proto.Marshal(bc)
}

// UnmarshalBucketConfig decodes a BucketConfig from proto wire format bytes.
func UnmarshalBucketConfig(data []byte) (*BucketConfig, error) {
	bc := &BucketConfig{}
	if err := proto.Unmarshal(data, bc); err != nil {
		return nil, err
	}
	return bc, nil
}

// MarshalQuasarClusterConfig encodes a QuasarClusterConfig as proto wire format bytes.
func MarshalQuasarClusterConfig(cfg *QuasarClusterConfig) []byte {
	if cfg == nil {
		return nil
	}
	b, _ := proto.Marshal(cfg)
	return b
}

// UnmarshalQuasarClusterConfig decodes a QuasarClusterConfig from proto wire format bytes.
func UnmarshalQuasarClusterConfig(data []byte) (*QuasarClusterConfig, error) {
	cfg := &QuasarClusterConfig{}
	if err := proto.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// AppendQuasarSnapshotBytes is retained for compatibility with callers that
// previously appended fields 22/23 onto a Snapshot marshaled before protoc
// regeneration. Now that Snapshot natively includes QuasarBuckets and
// QuasarClusterConfig, Snapshot() populates them directly and this returns base.
func AppendQuasarSnapshotBytes(base []byte, _ map[string]*BucketConfig, _ *QuasarClusterConfig) ([]byte, error) {
	return base, nil
}

// ParseQuasarSnapshotBytes parses legacy unknown snapshot bytes containing
// fields 22 (quasar_buckets) and 23 (quasar_cluster_config). With regenerated
// config.pb.go, those fields are decoded directly into Snapshot, so unknown is
// empty for new snapshots.
func ParseQuasarSnapshotBytes(unknown []byte) (map[string]*BucketConfig, *QuasarClusterConfig, error) {
	buckets := make(map[string]*BucketConfig)
	if len(unknown) == 0 {
		return buckets, nil, nil
	}
	var snap Snapshot
	if err := proto.Unmarshal(unknown, &snap); err != nil {
		// Fall back to skipping unknown fields safely if anything else was present.
		data := unknown
		for len(data) > 0 {
			num, typ, n := protowire.ConsumeTag(data)
			if n < 0 {
				return nil, nil, fmt.Errorf("consume tag: %w", protowire.ParseError(n))
			}
			data = data[n:]
			n = protowire.ConsumeFieldValue(num, typ, data)
			if n < 0 {
				return nil, nil, fmt.Errorf("skip field %d: %w", num, protowire.ParseError(n))
			}
			data = data[n:]
		}
		return buckets, nil, nil
	}
	for k, v := range snap.QuasarBuckets {
		buckets[k] = v
	}
	return buckets, snap.QuasarClusterConfig, nil
}
