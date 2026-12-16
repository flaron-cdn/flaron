package edgeops

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/oklog/ulid/v2"
)

// GenerateUUID generates a UUID of the specified version.
// Supported versions: "v4" (random), "v7" (time-ordered).
func GenerateUUID(version string) (string, error) {
	switch version {
	case "v4", "":
		id, err := uuid.NewRandom()
		if err != nil {
			return "", fmt.Errorf("generate uuid v4: %w", err)
		}
		return id.String(), nil
	case "v7":
		id, err := uuid.NewV7()
		if err != nil {
			return "", fmt.Errorf("generate uuid v7: %w", err)
		}
		return id.String(), nil
	default:
		return "", fmt.Errorf("%w: uuid version %s", ErrUnsupportedAlgorithm, version)
	}
}

var ulidEntropy = ulid.Monotonic(rand.Reader, 0)
var ulidMu sync.Mutex

// GenerateULID generates a ULID (Universally Unique Lexicographically Sortable Identifier).
// Uses a shared monotonic entropy source for correct ordering within the same millisecond.
func GenerateULID() (string, error) {
	ulidMu.Lock()
	defer ulidMu.Unlock()
	id, err := ulid.New(ulid.Timestamp(time.Now()), ulidEntropy)
	if err != nil {
		return "", fmt.Errorf("generate ulid: %w", err)
	}
	return id.String(), nil
}

const nanoidAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"

// GenerateNanoid generates a Nano ID with the given length.
// Default length is 21. Minimum 1, maximum 256.
// Uses a 64-character URL-safe alphabet with crypto/rand.
func GenerateNanoid(length int) (string, error) {
	if length <= 0 {
		length = 21
	}
	if length > 256 {
		return "", fmt.Errorf("edgeops: nanoid length must be 1-256, got %d", length)
	}

	const mask = 63 // 64-char alphabet = 6 bits per char
	step := (length*7)/5 + 1

	result := make([]byte, 0, length)
	buf := make([]byte, step)

	for len(result) < length {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("generate nanoid: %w", err)
		}
		for _, b := range buf {
			result = append(result, nanoidAlphabet[int(b)&mask])
			if len(result) == length {
				break
			}
		}
	}

	return string(result), nil
}

// KSUID epoch: 2014-05-13T16:53:20Z
const ksuidEpoch = 1400000000

// GenerateKSUID generates a K-Sortable Unique Identifier.
// Format: 4-byte timestamp (seconds since KSUID epoch) + 16-byte random payload,
// base62-encoded to a 27-character string.
func GenerateKSUID() (string, error) {
	var payload [20]byte

	ts := uint32(time.Now().Unix() - ksuidEpoch)
	binary.BigEndian.PutUint32(payload[:4], ts)

	if _, err := rand.Read(payload[4:]); err != nil {
		return "", fmt.Errorf("generate ksuid: %w", err)
	}

	return base62EncodeKSUID(payload[:]), nil
}

const ksuidEncodedLen = 27

func base62EncodeKSUID(data []byte) string {
	encoded := Base62Encode(data)
	if len(encoded) >= ksuidEncodedLen {
		return encoded
	}
	var sb strings.Builder
	sb.Grow(ksuidEncodedLen)
	for range ksuidEncodedLen - len(encoded) {
		sb.WriteByte('0')
	}
	sb.WriteString(encoded)
	return sb.String()
}

// SnowflakeGenerator produces Twitter-style snowflake IDs.
// Layout: 1 bit unused | 41 bits ms timestamp | 10 bits node ID | 12 bits sequence
type SnowflakeGenerator struct {
	mu       sync.Mutex
	epoch    int64
	nodeID   int64
	sequence int64
	lastTime int64
}

const (
	snowflakeNodeBits     = 10
	snowflakeSequenceBits = 12
	snowflakeMaxNode      = (1 << snowflakeNodeBits) - 1
	snowflakeMaxSequence  = (1 << snowflakeSequenceBits) - 1
	snowflakeTimeShift    = snowflakeNodeBits + snowflakeSequenceBits
	snowflakeNodeShift    = snowflakeSequenceBits

	// 2024-01-01T00:00:00Z
	snowflakeDefaultEpoch = 1704067200000
)

func NewSnowflakeGenerator(nodeID int64) (*SnowflakeGenerator, error) {
	if nodeID < 0 || nodeID > snowflakeMaxNode {
		return nil, fmt.Errorf("edgeops: snowflake node ID must be 0-%d, got %d", snowflakeMaxNode, nodeID)
	}
	return &SnowflakeGenerator{
		epoch:  snowflakeDefaultEpoch,
		nodeID: nodeID,
	}, nil
}

func (g *SnowflakeGenerator) Generate() (int64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := time.Now().UnixMilli()
	if now == g.lastTime {
		g.sequence = (g.sequence + 1) & snowflakeMaxSequence
		if g.sequence == 0 {
			for now <= g.lastTime {
				now = time.Now().UnixMilli()
			}
		}
	} else {
		g.sequence = 0
	}

	g.lastTime = now

	id := ((now - g.epoch) << snowflakeTimeShift) |
		(g.nodeID << snowflakeNodeShift) |
		g.sequence

	return id, nil
}

// GenerateSnowflake produces a snowflake ID string from the given generator.
func GenerateSnowflake(gen *SnowflakeGenerator) (string, error) {
	id, err := gen.Generate()
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(id, 10), nil
}
