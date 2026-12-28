package pwstrength

import _ "embed"

//go:embed assets/pw-meter.js
var pwMeterJS []byte

// MeterJS returns a defensive copy of the embedded progressive-enhancement
// password quality meter script (/.edge/pw-meter.js).
func MeterJS() []byte {
	return append([]byte(nil), pwMeterJS...)
}
