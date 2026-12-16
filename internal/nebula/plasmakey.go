package nebula

import "strings"

// EncodePlasmaPath encodes a URL path for use as a Plasma key suffix.
// Plasma keys allow [a-zA-Z0-9:._-]; paths contain '/' and potentially
// '_', so both must be escaped. Scheme: '/' -> '_S', '_' -> '_U'.
func EncodePlasmaPath(path string) string {
	// Fast path: no characters to escape.
	if !strings.ContainsAny(path, "/_") {
		return path
	}

	var b strings.Builder
	b.Grow(len(path) + len(path)/4)
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '/':
			b.WriteString("_S")
		case '_':
			b.WriteString("_U")
		default:
			b.WriteByte(path[i])
		}
	}
	return b.String()
}

// DecodePlasmaPath reverses EncodePlasmaPath.
func DecodePlasmaPath(encoded string) string {
	if !strings.Contains(encoded, "_") {
		return encoded
	}

	var b strings.Builder
	b.Grow(len(encoded))
	for i := 0; i < len(encoded); i++ {
		if encoded[i] == '_' && i+1 < len(encoded) {
			switch encoded[i+1] {
			case 'S':
				b.WriteByte('/')
				i++
				continue
			case 'U':
				b.WriteByte('_')
				i++
				continue
			}
		}
		b.WriteByte(encoded[i])
	}
	return b.String()
}
