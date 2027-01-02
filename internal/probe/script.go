package probe

import _ "embed"

//go:embed assets/probe.js
var probeScriptBytes []byte

// ScriptContentType is the Content-Type header value for /.edge/probe.js.
const ScriptContentType = "application/javascript; charset=utf-8"

// ScriptBytes returns a copy of the embedded same-origin probe.js script.
func ScriptBytes() []byte {
	out := make([]byte, len(probeScriptBytes))
	copy(out, probeScriptBytes)
	return out
}
