package pb

import "google.golang.org/protobuf/proto"

// MarshalObjectMetadata encodes an ObjectMetadata as proto wire format bytes.
func MarshalObjectMetadata(m *ObjectMetadata) ([]byte, error) {
	if m == nil {
		return nil, nil
	}
	return proto.Marshal(m)
}

// UnmarshalObjectMetadata decodes an ObjectMetadata from proto wire format bytes.
func UnmarshalObjectMetadata(data []byte) (*ObjectMetadata, error) {
	m := &ObjectMetadata{}
	if err := proto.Unmarshal(data, m); err != nil {
		return nil, err
	}
	return m, nil
}
