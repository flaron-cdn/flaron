package edgeops

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestHash(t *testing.T) {
	tests := []struct {
		name      string
		algorithm string
		input     string
		wantLen   int
		wantErr   bool
	}{
		{name: "sha256", algorithm: "sha256", input: "hello", wantLen: 64},
		{name: "sha256 default", algorithm: "", input: "hello", wantLen: 64},
		{name: "sha1", algorithm: "sha1", input: "hello", wantLen: 40},
		{name: "md5", algorithm: "md5", input: "hello", wantLen: 32},
		{name: "sha384", algorithm: "sha384", input: "hello", wantLen: 96},
		{name: "sha512", algorithm: "sha512", input: "hello", wantLen: 128},
		{name: "unsupported", algorithm: "blake2", input: "hello", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := Hash(tc.algorithm, []byte(tc.input))
			if tc.wantErr {
				if err == nil {
					t.Error("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(result) != tc.wantLen {
				t.Errorf("len = %d, want %d", len(result), tc.wantLen)
			}
			if _, err := hex.DecodeString(result); err != nil {
				t.Errorf("result is not valid hex: %v", err)
			}
		})
	}

	t.Run("deterministic", func(t *testing.T) {
		a, _ := Hash("sha256", []byte("test"))
		b, _ := Hash("sha256", []byte("test"))
		if a != b {
			t.Error("same input should produce same hash")
		}
	})
}

func TestComputeHMAC(t *testing.T) {
	key := []byte("secret-key")
	data := []byte("message")

	result := ComputeHMAC(key, data)
	if len(result) != 64 {
		t.Errorf("HMAC length = %d, want 64 hex chars", len(result))
	}

	if _, err := hex.DecodeString(result); err != nil {
		t.Errorf("result is not valid hex: %v", err)
	}

	// Deterministic
	result2 := ComputeHMAC(key, data)
	if result != result2 {
		t.Error("same key+data should produce same HMAC")
	}

	// Different key produces different result
	result3 := ComputeHMAC([]byte("other-key"), data)
	if result == result3 {
		t.Error("different key should produce different HMAC")
	}
}

func TestSignJWT_HS256(t *testing.T) {
	key := []byte("my-secret-key-for-signing")
	claims := map[string]string{
		"sub":  "user-123",
		"role": "admin",
	}

	token, err := SignJWT("HS256", key, claims)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	if !strings.HasPrefix(token, "eyJ") {
		t.Error("expected JWT format")
	}

	// Verify
	parsed, err := jwt.Parse(token, func(_ *jwt.Token) (any, error) {
		return key, nil
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	mapClaims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		t.Fatal("expected MapClaims")
	}
	if mapClaims["sub"] != "user-123" {
		t.Errorf("sub = %v, want user-123", mapClaims["sub"])
	}
}

func TestSignJWT_RS256(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privKey),
	})

	claims := map[string]string{"iss": "flaron"}
	token, err := SignJWT("RS256", keyPEM, claims)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	// Verify with public key
	parsed, err := jwt.Parse(token, func(_ *jwt.Token) (any, error) {
		return &privKey.PublicKey, nil
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	mapClaims := parsed.Claims.(jwt.MapClaims)
	if mapClaims["iss"] != "flaron" {
		t.Errorf("iss = %v, want flaron", mapClaims["iss"])
	}
}

func TestSignJWT_DefaultAlgorithm(t *testing.T) {
	key := []byte("key")
	_, err := SignJWT("", key, map[string]string{"sub": "test"})
	if err != nil {
		t.Fatalf("default algorithm should work: %v", err)
	}
}

func TestSignJWT_UnsupportedAlgorithm(t *testing.T) {
	_, err := SignJWT("ES256", []byte("key"), map[string]string{})
	if err == nil {
		t.Error("expected error for unsupported algorithm")
	}
}

func TestEncryptDecryptAES(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("sensitive data for encryption test")

	ciphertext, err := EncryptAES(key, plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	if string(ciphertext) == string(plaintext) {
		t.Error("ciphertext should differ from plaintext")
	}

	decrypted, err := DecryptAES(key, ciphertext)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if string(decrypted) != string(plaintext) {
		t.Errorf("decrypted = %q, want %q", decrypted, plaintext)
	}
}

func TestEncryptAES_InvalidKeyLength(t *testing.T) {
	_, err := EncryptAES([]byte("short"), []byte("data"))
	if err == nil {
		t.Error("expected error for short key")
	}
}

func TestDecryptAES_InvalidKeyLength(t *testing.T) {
	_, err := DecryptAES([]byte("short"), []byte("data"))
	if err == nil {
		t.Error("expected error for short key")
	}
}

func TestDecryptAES_InvalidData(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	_, err := DecryptAES(key, []byte("too-short"))
	if err == nil {
		t.Error("expected error for invalid ciphertext")
	}
}

func TestDecryptAES_WrongKey(t *testing.T) {
	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	_, _ = rand.Read(key1)
	_, _ = rand.Read(key2)

	ciphertext, err := EncryptAES(key1, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = DecryptAES(key2, ciphertext)
	if err == nil {
		t.Error("expected error for wrong key")
	}
}

func TestRandomBytes(t *testing.T) {
	tests := []struct {
		name    string
		n       int
		wantLen int
		wantErr bool
	}{
		{name: "16 bytes", n: 16, wantLen: 32},
		{name: "32 bytes", n: 32, wantLen: 64},
		{name: "1 byte", n: 1, wantLen: 2},
		{name: "max", n: 1024, wantLen: 2048},
		{name: "zero", n: 0, wantErr: true},
		{name: "negative", n: -1, wantErr: true},
		{name: "too large", n: 1025, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := RandomBytes(tc.n)
			if tc.wantErr {
				if err == nil {
					t.Error("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(result) != tc.wantLen {
				t.Errorf("len = %d, want %d", len(result), tc.wantLen)
			}
			if _, err := hex.DecodeString(result); err != nil {
				t.Errorf("not valid hex: %v", err)
			}
		})
	}

	t.Run("unique", func(t *testing.T) {
		a, _ := RandomBytes(16)
		b, _ := RandomBytes(16)
		if a == b {
			t.Error("random bytes should be unique")
		}
	})
}

func BenchmarkHash(b *testing.B) {
	data := []byte("benchmark input data for hashing")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = Hash("sha256", data)
	}
}

func BenchmarkComputeHMAC(b *testing.B) {
	key := []byte("benchmark-key")
	data := []byte("benchmark input data")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ComputeHMAC(key, data)
	}
}

func BenchmarkEncryptAES(b *testing.B) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	data := []byte("benchmark plaintext for AES-GCM encryption")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = EncryptAES(key, data)
	}
}
