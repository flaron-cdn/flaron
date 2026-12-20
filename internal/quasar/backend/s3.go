package backend

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	emptyBodyHash   = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	unsignedPayload = "UNSIGNED-PAYLOAD"
	s3Service       = "s3"
	awsAlgorithm    = "AWS4-HMAC-SHA256"
)

type s3Backend struct {
	endpoint  string
	bucket    string
	region    string
	pathStyle bool
	cred      *Credential
	client    *http.Client
	logger    *slog.Logger
}

func newS3Backend(endpoint, bucket, region string, pathStyle bool, cred *Credential, logger *slog.Logger) *s3Backend {
	return &s3Backend{
		endpoint:  strings.TrimRight(endpoint, "/"),
		bucket:    bucket,
		region:    region,
		pathStyle: pathStyle,
		cred:      cred,
		client:    newSafeHTTPClient(),
		logger:    logger,
	}
}

func (b *s3Backend) objectURL(key string) (string, error) {
	escapedKey, err := ValidateAndEscapeKey(key)
	if err != nil {
		return "", err
	}
	base, err := b.bucketURL()
	if err != nil {
		return "", err
	}
	return base + "/" + escapedKey, nil
}

func (b *s3Backend) bucketURL() (string, error) {
	if err := ValidateS3BucketName(b.bucket); err != nil {
		return "", err
	}
	if b.pathStyle {
		return b.endpoint + "/" + url.PathEscape(b.bucket), nil
	}
	u, err := url.Parse(b.endpoint)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid s3 endpoint")
	}
	u.Host = b.bucket + "." + u.Host
	return strings.TrimRight(u.String(), "/"), nil
}

func (b *s3Backend) sign(req *http.Request, bodyHash string) {
	if b.cred == nil || b.cred.AccessKeyID == "" {
		return
	}
	sigV4Sign(req, bodyHash, b.region, s3Service, b.cred.AccessKeyID, b.cred.Secret)
}

func (b *s3Backend) Get(ctx context.Context, key string) (io.ReadCloser, *ObjectInfo, error) {
	targetURL, err := b.objectURL(key)
	if err != nil {
		return nil, nil, fmt.Errorf("s3 get: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("s3 get: %w", err)
	}
	b.sign(req, emptyBodyHash)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("s3 get: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, nil, ErrObjectNotFound
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, nil, fmt.Errorf("s3 get: unexpected status %d", resp.StatusCode)
	}
	return resp.Body, headersToInfo(key, resp.Header), nil
}

func (b *s3Backend) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) (*ObjectInfo, error) {
	targetURL, err := b.objectURL(key)
	if err != nil {
		return nil, fmt.Errorf("s3 put: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, r)
	if err != nil {
		return nil, fmt.Errorf("s3 put: %w", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if size > 0 {
		req.ContentLength = size
	}
	b.sign(req, unsignedPayload)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 put: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
	default:
		return nil, fmt.Errorf("s3 put: unexpected status %d", resp.StatusCode)
	}
	info := headersToInfo(key, resp.Header)
	if contentType != "" && info.ContentType == "" {
		info.ContentType = contentType
	}
	if size > 0 && info.Size == 0 {
		info.Size = size
	}
	return info, nil
}

func (b *s3Backend) Delete(ctx context.Context, key string) error {
	targetURL, err := b.objectURL(key)
	if err != nil {
		return fmt.Errorf("s3 delete: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, targetURL, nil)
	if err != nil {
		return fmt.Errorf("s3 delete: %w", err)
	}
	b.sign(req, emptyBodyHash)
	resp, err := b.client.Do(req)
	if err != nil {
		return fmt.Errorf("s3 delete: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return ErrObjectNotFound
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("s3 delete: unexpected status %d", resp.StatusCode)
	}
	return nil
}

func (b *s3Backend) Head(ctx context.Context, key string) (*ObjectInfo, error) {
	targetURL, err := b.objectURL(key)
	if err != nil {
		return nil, fmt.Errorf("s3 head: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("s3 head: %w", err)
	}
	b.sign(req, emptyBodyHash)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 head: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrObjectNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("s3 head: unexpected status %d", resp.StatusCode)
	}
	return headersToInfo(key, resp.Header), nil
}

func (b *s3Backend) List(ctx context.Context, prefix, cursor string, limit int) ([]*ObjectInfo, string, error) {
	if limit <= 0 {
		limit = 100
	}
	base, err := b.bucketURL()
	if err != nil {
		return nil, "", fmt.Errorf("s3 list: %w", err)
	}
	rawURL := base + "?list-type=2&max-keys=" + strconv.Itoa(limit)
	if prefix != "" {
		rawURL += "&prefix=" + url.QueryEscape(prefix)
	}
	if cursor != "" {
		rawURL += "&continuation-token=" + url.QueryEscape(cursor)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("s3 list: %w", err)
	}
	b.sign(req, emptyBodyHash)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("s3 list: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("s3 list: unexpected status %d", resp.StatusCode)
	}
	return parseListBucketResult(resp.Body)
}

// S3 ListObjectsV2 XML response types.

type s3ListBucketResult struct {
	XMLName               xml.Name   `xml:"ListBucketResult"`
	Contents              []s3Object `xml:"Contents"`
	NextContinuationToken string     `xml:"NextContinuationToken"`
}

type s3Object struct {
	Key          string `xml:"Key"`
	Size         int64  `xml:"Size"`
	ETag         string `xml:"ETag"`
	LastModified string `xml:"LastModified"`
}

func parseListBucketResult(body io.Reader) ([]*ObjectInfo, string, error) {
	var result s3ListBucketResult
	if err := xml.NewDecoder(io.LimitReader(body, maxListXMLBytes)).Decode(&result); err != nil {
		return nil, "", fmt.Errorf("s3 list: decode: %w", err)
	}
	infos := make([]*ObjectInfo, 0, len(result.Contents))
	for _, obj := range result.Contents {
		info := &ObjectInfo{
			Key:  obj.Key,
			Size: obj.Size,
			ETag: obj.ETag,
		}
		if obj.LastModified != "" {
			if t, err := time.Parse(time.RFC3339, obj.LastModified); err == nil {
				info.UpdatedAt = t
			}
		}
		infos = append(infos, info)
	}
	return infos, result.NextContinuationToken, nil
}

// sigV4Sign adds AWS Signature Version 4 headers to req.
// bodyHash must be the lowercase hex SHA-256 of the request body,
// or "UNSIGNED-PAYLOAD" for streaming uploads.
func sigV4Sign(req *http.Request, bodyHash, region, service, accessKey, secretKey string) {
	now := time.Now().UTC()
	dateStamp := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")

	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", bodyHash)

	// Canonical headers — host + x-amz-* headers, sorted.
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}

	signedHeadersList := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	sort.Strings(signedHeadersList)

	var canonicalHeaders strings.Builder
	for _, h := range signedHeadersList {
		switch h {
		case "host":
			canonicalHeaders.WriteString("host:" + host + "\n")
		default:
			canonicalHeaders.WriteString(h + ":" + strings.TrimSpace(req.Header.Get(h)) + "\n")
		}
	}
	signedHeaders := strings.Join(signedHeadersList, ";")

	// Canonical query string — sorted by key.
	canonicalQuery := canonicalQueryString(req.URL.Query())

	canonicalPath := req.URL.EscapedPath()
	if canonicalPath == "" {
		canonicalPath = "/"
	}

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalPath,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		bodyHash,
	}, "\n")

	credentialScope := strings.Join([]string{dateStamp, region, service, "aws4_request"}, "/")
	requestHash := sha256Hex(canonicalRequest)

	stringToSign := strings.Join([]string{
		awsAlgorithm,
		amzDate,
		credentialScope,
		requestHash,
	}, "\n")

	signingKey := sigV4Key(secretKey, dateStamp, region, service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	req.Header.Set("Authorization", fmt.Sprintf(
		"%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		awsAlgorithm, accessKey, credentialScope, signedHeaders, signature,
	))
}

func sigV4Key(secret, date, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), date)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// canonicalQueryString returns the AWS canonical query string: keys sorted,
// keys and values percent-encoded per SigV4 spec.
func canonicalQueryString(vals url.Values) string {
	if len(vals) == 0 {
		return ""
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(vals))
	for _, k := range keys {
		for _, v := range vals[k] {
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	return strings.Join(parts, "&")
}
