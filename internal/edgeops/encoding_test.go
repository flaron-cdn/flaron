package edgeops

import (
	"bytes"
	"testing"
)

func TestBase64Roundtrip(t *testing.T) {
	input := []byte("hello world, this is a test!")

	variants := []string{"", "url", "url_nopad", "nopad"}
	for _, v := range variants {
		t.Run("variant_"+v, func(t *testing.T) {
			encoded := Base64Encode(input, v)
			decoded, err := Base64Decode(encoded, v)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !bytes.Equal(decoded, input) {
				t.Errorf("roundtrip failed: got %q", decoded)
			}
		})
	}
}

func TestBase64DecodeInvalid(t *testing.T) {
	_, err := Base64Decode("!!!not-base64!!!", "")
	if err == nil {
		t.Error("expected error")
	}
}

func TestBase32Roundtrip(t *testing.T) {
	input := []byte("hello world")

	variants := []string{"", "crockford", "nopad"}
	for _, v := range variants {
		t.Run("variant_"+v, func(t *testing.T) {
			encoded := Base32Encode(input, v)
			decoded, err := Base32Decode(encoded, v)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !bytes.Equal(decoded, input) {
				t.Errorf("roundtrip failed: got %q", decoded)
			}
		})
	}
}

func TestBase32CrockfordCaseInsensitive(t *testing.T) {
	input := []byte("test")
	encoded := Base32Encode(input, "crockford")
	lower := bytes.ToLower([]byte(encoded))
	decoded, err := Base32Decode(string(lower), "crockford")
	if err != nil {
		t.Fatalf("decode lowercase: %v", err)
	}
	if !bytes.Equal(decoded, input) {
		t.Errorf("case-insensitive decode failed")
	}
}

func TestHexRoundtrip(t *testing.T) {
	input := []byte("hex test data")
	encoded := HexEncode(input)
	decoded, err := HexDecode(encoded)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !bytes.Equal(decoded, input) {
		t.Errorf("roundtrip failed")
	}
}

func TestHexDecodeInvalid(t *testing.T) {
	_, err := HexDecode("not-hex-gg")
	if err == nil {
		t.Error("expected error")
	}
}

func TestURLRoundtrip(t *testing.T) {
	tests := []struct {
		input string
	}{
		{"hello world"},
		{"key=value&foo=bar"},
		{"special chars: @#$%^&*()"},
		{"unicode: 日本語"},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			encoded := URLEncode(tc.input)
			decoded, err := URLDecode(encoded)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if decoded != tc.input {
				t.Errorf("got %q, want %q", decoded, tc.input)
			}
		})
	}
}

func TestBase36Roundtrip(t *testing.T) {
	inputs := [][]byte{
		{0x01},
		{0xde, 0xad, 0xbe, 0xef},
		{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07},
	}

	for _, input := range inputs {
		encoded := Base36Encode(input)
		decoded, err := Base36Decode(encoded)
		if err != nil {
			t.Fatalf("decode %x: %v", input, err)
		}
		// big.Int.Bytes() strips leading zeros, so compare without them
		trimmed := input
		for len(trimmed) > 1 && trimmed[0] == 0 {
			trimmed = trimmed[1:]
		}
		if !bytes.Equal(decoded, trimmed) {
			t.Errorf("roundtrip failed for %x: got %x", input, decoded)
		}
	}
}

func TestBase36DecodeInvalid(t *testing.T) {
	_, err := Base36Decode("!!!")
	if err == nil {
		t.Error("expected error")
	}
}

func TestBase62Roundtrip(t *testing.T) {
	inputs := [][]byte{
		{0x01},
		{0xde, 0xad, 0xbe, 0xef},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}

	for _, input := range inputs {
		encoded := Base62Encode(input)
		decoded, err := Base62Decode(encoded)
		if err != nil {
			t.Fatalf("decode %x: %v", input, err)
		}
		if !bytes.Equal(decoded, input) {
			t.Errorf("roundtrip failed for %x: got %x", input, decoded)
		}
	}
}

func TestBase62EncodeZero(t *testing.T) {
	result := Base62Encode([]byte{})
	if result != "0" {
		t.Errorf("empty input should encode to '0', got %q", result)
	}
}

func TestBase62DecodeInvalidChar(t *testing.T) {
	_, err := Base62Decode("abc!!!")
	if err == nil {
		t.Error("expected error")
	}
}

func BenchmarkBase64Encode(b *testing.B) {
	data := []byte("benchmark data for encoding performance test with some padding")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		Base64Encode(data, "")
	}
}
