package edgeops

import (
	"encoding/json"
	"fmt"
)

// DecodeJSON parses raw JSON bytes into a map for dot-path field resolution.
func DecodeJSON(data []byte) (map[string]any, error) {
	var result map[string]any
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode json: %w", err)
	}
	return result, nil
}
