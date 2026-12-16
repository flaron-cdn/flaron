package edgeops

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
)

var ErrDecodeError = errors.New("edgeops: decode error")

// --- Base64 ---

func Base64Encode(data []byte, variant string) string {
	switch variant {
	case "url":
		return base64.URLEncoding.EncodeToString(data)
	case "url_nopad":
		return base64.RawURLEncoding.EncodeToString(data)
	case "nopad":
		return base64.RawStdEncoding.EncodeToString(data)
	default:
		return base64.StdEncoding.EncodeToString(data)
	}
}

func Base64Decode(s, variant string) ([]byte, error) {
	var enc *base64.Encoding
	switch variant {
	case "url":
		enc = base64.URLEncoding
	case "url_nopad":
		enc = base64.RawURLEncoding
	case "nopad":
		enc = base64.RawStdEncoding
	default:
		enc = base64.StdEncoding
	}
	data, err := enc.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: base64: %v", ErrDecodeError, err)
	}
	return data, nil
}

// --- Base32 ---

var crockfordBase32 = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

func Base32Encode(data []byte, variant string) string {
	switch variant {
	case "crockford":
		return crockfordBase32.EncodeToString(data)
	case "nopad":
		return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(data)
	default:
		return base32.StdEncoding.EncodeToString(data)
	}
}

func Base32Decode(s, variant string) ([]byte, error) {
	var enc *base32.Encoding
	switch variant {
	case "crockford":
		enc = crockfordBase32
		s = strings.ToUpper(s)
	case "nopad":
		enc = base32.StdEncoding.WithPadding(base32.NoPadding)
	default:
		enc = base32.StdEncoding
	}
	data, err := enc.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: base32: %v", ErrDecodeError, err)
	}
	return data, nil
}

// --- Hex ---

func HexEncode(data []byte) string {
	return hex.EncodeToString(data)
}

func HexDecode(s string) ([]byte, error) {
	data, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: hex: %v", ErrDecodeError, err)
	}
	return data, nil
}

// --- URL encoding ---

func URLEncode(s string) string {
	return url.QueryEscape(s)
}

func URLDecode(s string) (string, error) {
	result, err := url.QueryUnescape(s)
	if err != nil {
		return "", fmt.Errorf("%w: url: %v", ErrDecodeError, err)
	}
	return result, nil
}

// --- Base36 ---

func Base36Encode(data []byte) string {
	n := new(big.Int).SetBytes(data)
	return strings.ToLower(n.Text(36))
}

func Base36Decode(s string) ([]byte, error) {
	n := new(big.Int)
	if _, ok := n.SetString(s, 36); !ok {
		return nil, fmt.Errorf("%w: base36: invalid input", ErrDecodeError)
	}
	return n.Bytes(), nil
}

// --- Base62 ---

const base62Chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func Base62Encode(data []byte) string {
	n := new(big.Int).SetBytes(data)
	if n.Sign() == 0 {
		return "0"
	}
	base := big.NewInt(62)
	var result []byte
	mod := new(big.Int)
	for n.Sign() > 0 {
		n.DivMod(n, base, mod)
		result = append(result, base62Chars[mod.Int64()])
	}
	// Reverse
	for i, j := 0, len(result)-1; i < j; i, j = i+1, j-1 {
		result[i], result[j] = result[j], result[i]
	}
	return string(result)
}

func Base62Decode(s string) ([]byte, error) {
	n := new(big.Int)
	base := big.NewInt(62)
	for _, c := range s {
		idx := strings.IndexRune(base62Chars, c)
		if idx < 0 {
			return nil, fmt.Errorf("%w: base62: invalid char %q", ErrDecodeError, c)
		}
		n.Mul(n, base)
		n.Add(n, big.NewInt(int64(idx)))
	}
	return n.Bytes(), nil
}
