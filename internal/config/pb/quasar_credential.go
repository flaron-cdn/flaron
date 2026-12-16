package pb

import "log/slog"

// LogValue redacts credentials when logged via slog so EncryptedSecret never
// leaks into structured logs. Use AccessKeyId for non-sensitive identification.
func (c *BackendCredential) LogValue() slog.Value {
	return slog.StringValue("[redacted]")
}
