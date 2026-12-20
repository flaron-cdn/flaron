package email

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	sesServiceName   = "ses"
	sesSigningAlgo   = "AWS4-HMAC-SHA256"
	sesOutboundPath  = "/v2/email/outbound-emails"
	maxAWSRegionLen  = 32
	maxErrorBodySnap = 512
)

type sesSender struct {
	cfg               ProviderConfig
	client            *http.Client
	endpointURL       string
	allowInsecureHTTP bool
	nowFunc           func() time.Time
}

func validateAWSRegion(region string) error {
	region = strings.TrimSpace(region)
	if region == "" || len(region) > maxAWSRegionLen {
		return errors.New("email: ses requires a valid aws_region")
	}
	if region[0] == '-' || region[len(region)-1] == '-' {
		return fmt.Errorf("email: invalid aws_region %q", region)
	}
	for i := 0; i < len(region); i++ {
		c := region[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return fmt.Errorf("email: invalid aws_region %q (must match ^[a-z0-9-]+$)", region)
		}
	}
	return nil
}

func newSESSender(cfg ProviderConfig, client *http.Client, endpointOverride string, allowInsecureHTTP bool, nowFn func() time.Time) (*sesSender, error) {
	region := strings.TrimSpace(cfg.AWSRegion)
	base := fmt.Sprintf("https://email.%s.amazonaws.com", region)
	if endpointOverride != "" {
		if _, err := validateEndpointURL(endpointOverride, allowInsecureHTTP); err != nil {
			return nil, fmt.Errorf("email: invalid ses endpoint override: %w", err)
		}
		base = endpointOverride
	}
	return &sesSender{
		cfg:               cfg,
		client:            client,
		endpointURL:       base + sesOutboundPath,
		allowInsecureHTTP: allowInsecureHTTP,
		nowFunc:           nowFn,
	}, nil
}

func (s *sesSender) Type() string { return ProviderSES }

type sesContentValue struct {
	Data    string `json:"Data"`
	Charset string `json:"Charset"`
}

type sesBody struct {
	HTML *sesContentValue `json:"Html,omitempty"`
	Text *sesContentValue `json:"Text,omitempty"`
}

type sesSimpleEmail struct {
	Subject sesContentValue `json:"Subject"`
	Body    sesBody         `json:"Body"`
}

type sesEmailContent struct {
	Simple sesSimpleEmail `json:"Simple"`
}

type sesDestination struct {
	ToAddresses []string `json:"ToAddresses"`
}

type sesMessageTag struct {
	Name  string `json:"Name"`
	Value string `json:"Value"`
}

type sesSendRequest struct {
	FromEmailAddress string          `json:"FromEmailAddress"`
	Destination      sesDestination  `json:"Destination"`
	ReplyToAddresses []string        `json:"ReplyToAddresses,omitempty"`
	Content          sesEmailContent `json:"Content"`
	EmailTags        []sesMessageTag `json:"EmailTags,omitempty"`
}

func (s *sesSender) Send(ctx context.Context, msg Message) (*SendResult, error) {
	if err := validateMessage(msg); err != nil {
		return nil, err
	}

	payloadObj := sesSendRequest{
		FromEmailAddress: formatFromHeader(s.cfg.FromName, s.cfg.FromAddress),
		Destination: sesDestination{
			ToAddresses: []string{strings.TrimSpace(msg.To)},
		},
		Content: sesEmailContent{
			Simple: sesSimpleEmail{
				Subject: sesContentValue{
					Data:    msg.Subject,
					Charset: "UTF-8",
				},
			},
		},
	}
	if replyTo := strings.TrimSpace(s.cfg.ReplyTo); replyTo != "" {
		payloadObj.ReplyToAddresses = []string{replyTo}
	}
	if msg.HTMLBody != "" {
		payloadObj.Content.Simple.Body.HTML = &sesContentValue{
			Data:    msg.HTMLBody,
			Charset: "UTF-8",
		}
	}
	if msg.TextBody != "" {
		payloadObj.Content.Simple.Body.Text = &sesContentValue{
			Data:    msg.TextBody,
			Charset: "UTF-8",
		}
	}
	if len(msg.Tags) > 0 {
		keys := make([]string, 0, len(msg.Tags))
		for k := range msg.Tags {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			payloadObj.EmailTags = append(payloadObj.EmailTags, sesMessageTag{
				Name:  k,
				Value: msg.Tags[k],
			})
		}
	}

	payloadBytes, err := json.Marshal(payloadObj)
	if err != nil {
		return nil, fmt.Errorf("email: ses marshal payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpointURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, fmt.Errorf("email: ses build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	signAWSV4Request(
		req,
		payloadBytes,
		strings.TrimSpace(s.cfg.AWSAccessKeyID),
		strings.TrimSpace(s.cfg.AWSSecretAccessKey),
		strings.TrimSpace(s.cfg.AWSRegion),
		sesServiceName,
		s.nowFunc().UTC(),
	)

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("email: ses request failed: %w", sanitizeHTTPError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := readLimitedBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("email: ses read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("email: ses returned HTTP %d: %s", resp.StatusCode, extractProviderErrorMessage(respBody))
	}

	var out struct {
		MessageID string `json:"MessageId"`
	}
	_ = json.Unmarshal(respBody, &out)

	return &SendResult{
		ProviderMessageID: out.MessageID,
		ProviderType:      ProviderSES,
		StatusCode:        resp.StatusCode,
	}, nil
}

// signAWSV4Request signs req in-place using AWS Signature Version 4
// (AWS4-HMAC-SHA256) with zero external dependencies.
func signAWSV4Request(req *http.Request, payload []byte, accessKey, secretKey, region, service string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	payloadHash := sha256Hex(payload)

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}

	canonicalReq, signedHeaders := buildAWSV4CanonicalRequest(req.Method, req.URL, host, req.Header, payloadHash)
	credScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := fmt.Sprintf("%s\n%s\n%s\n%s",
		sesSigningAlgo,
		amzDate,
		credScope,
		sha256Hex([]byte(canonicalReq)),
	)

	signingKey := deriveAWSV4SigningKey(secretKey, dateStamp, region, service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sesSigningAlgo,
		accessKey,
		credScope,
		signedHeaders,
		signature,
	)
	req.Header.Set("Authorization", authHeader)
}

func buildAWSV4CanonicalRequest(method string, u *url.URL, host string, hdr http.Header, payloadHash string) (canonicalReq, signedHeaders string) {
	canonURI := "/"
	canonQuery := ""
	if u != nil {
		canonURI = awsV4CanonicalURI(u.Path)
		canonQuery = awsV4CanonicalQuery(u.Query())
	}

	// Build lowercase header map including host.
	lowerHeaders := make(map[string][]string, len(hdr)+1)
	if host != "" {
		lowerHeaders["host"] = []string{strings.TrimSpace(host)}
	}
	for k, vals := range hdr {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || lk == "authorization" {
			continue
		}
		for _, v := range vals {
			lowerHeaders[lk] = append(lowerHeaders[lk], collapseSpaces(strings.TrimSpace(v)))
		}
	}

	keys := make([]string, 0, len(lowerHeaders))
	for k := range lowerHeaders {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHdrs strings.Builder
	for _, k := range keys {
		canonHdrs.WriteString(k)
		canonHdrs.WriteByte(':')
		canonHdrs.WriteString(strings.Join(lowerHeaders[k], ","))
		canonHdrs.WriteByte('\n')
	}

	signedHeaders = strings.Join(keys, ";")
	canonicalReq = strings.Join([]string{
		strings.ToUpper(method),
		canonURI,
		canonQuery,
		canonHdrs.String(),
		signedHeaders,
		payloadHash,
	}, "\n")
	return canonicalReq, signedHeaders
}

func awsV4CanonicalURI(path string) string {
	if path == "" {
		return "/"
	}
	segments := strings.Split(path, "/")
	for i, seg := range segments {
		segments[i] = awsV4URIEncode(seg)
	}
	res := strings.Join(segments, "/")
	if !strings.HasPrefix(res, "/") {
		res = "/" + res
	}
	return res
}

func awsV4CanonicalQuery(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	type kv struct{ k, v string }
	pairs := make([]kv, 0, len(values))
	for k, vs := range values {
		ek := awsV4URIEncode(k)
		if len(vs) == 0 {
			pairs = append(pairs, kv{k: ek, v: ""})
			continue
		}
		for _, v := range vs {
			pairs = append(pairs, kv{k: ek, v: awsV4URIEncode(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

// awsV4URIEncode implements RFC 3986 percent-encoding required by AWS SigV4.
func awsV4URIEncode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	const upperHex = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0F])
		}
	}
	return b.String()
}

func collapseSpaces(s string) string {
	if !strings.Contains(s, "  ") && !strings.Contains(s, "\t") {
		return s
	}
	return strings.Join(strings.Fields(s), " ")
}

func deriveAWSV4SigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func extractProviderErrorMessage(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return "empty error response"
	}
	var parsed map[string]any
	if err := json.Unmarshal(trimmed, &parsed); err == nil {
		for _, k := range []string{"message", "Message", "error", "detail"} {
			if v, ok := parsed[k].(string); ok && strings.TrimSpace(v) != "" {
				return truncateForError(strings.TrimSpace(v))
			}
		}
	}
	return truncateForError(string(trimmed))
}

func truncateForError(s string) string {
	if len(s) <= maxErrorBodySnap {
		return s
	}
	return s[:maxErrorBodySnap] + "..."
}
