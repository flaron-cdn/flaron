package edgeops

import (
	"testing"
)

func TestDecodeJSON(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "valid object", input: `{"name":"alice","age":30}`, wantErr: false},
		{name: "nested", input: `{"user":{"email":"a@b.com","roles":["admin"]}}`, wantErr: false},
		{name: "empty object", input: `{}`, wantErr: false},
		{name: "invalid json", input: `{broken`, wantErr: true},
		{name: "array root", input: `[1,2,3]`, wantErr: true},
		{name: "string root", input: `"hello"`, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := DecodeJSON([]byte(tc.input))
			if tc.wantErr {
				if err == nil {
					t.Error("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if result == nil {
				t.Error("expected non-nil result")
			}
		})
	}
}
