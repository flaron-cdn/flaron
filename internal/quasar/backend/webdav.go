package backend

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

type webDAVBackend struct {
	baseURL  string
	basePath string
	cred     *Credential
	client   *http.Client
	logger   *slog.Logger
}

func newWebDAVBackend(baseURL string, cred *Credential, logger *slog.Logger) *webDAVBackend {
	base := strings.TrimRight(baseURL, "/")
	basePath := "/"
	if u, err := url.Parse(base); err == nil && u.Path != "" {
		basePath = strings.TrimRight(u.Path, "/") + "/"
	}
	return &webDAVBackend{
		baseURL:  base,
		basePath: basePath,
		cred:     cred,
		client:   newSafeHTTPClient(),
		logger:   logger,
	}
}

func (b *webDAVBackend) objectURL(key string) (string, error) {
	escapedKey, err := ValidateAndEscapeKey(key)
	if err != nil {
		return "", err
	}
	return b.baseURL + "/" + escapedKey, nil
}

func (b *webDAVBackend) addAuth(req *http.Request) {
	if b.cred != nil && b.cred.AccessKeyID != "" {
		req.SetBasicAuth(b.cred.AccessKeyID, b.cred.Secret)
	}
}

func (b *webDAVBackend) Get(ctx context.Context, key string) (io.ReadCloser, *ObjectInfo, error) {
	targetURL, err := b.objectURL(key)
	if err != nil {
		return nil, nil, fmt.Errorf("webdav get: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("webdav get: %w", err)
	}
	b.addAuth(req)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("webdav get: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, nil, ErrObjectNotFound
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, nil, fmt.Errorf("webdav get: unexpected status %d", resp.StatusCode)
	}
	return resp.Body, headersToInfo(key, resp.Header), nil
}

func (b *webDAVBackend) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) (*ObjectInfo, error) {
	targetURL, err := b.objectURL(key)
	if err != nil {
		return nil, fmt.Errorf("webdav put: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, r)
	if err != nil {
		return nil, fmt.Errorf("webdav put: %w", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if size > 0 {
		req.ContentLength = size
	}
	b.addAuth(req)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("webdav put: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
	default:
		return nil, fmt.Errorf("webdav put: unexpected status %d", resp.StatusCode)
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

func (b *webDAVBackend) Delete(ctx context.Context, key string) error {
	targetURL, err := b.objectURL(key)
	if err != nil {
		return fmt.Errorf("webdav delete: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, targetURL, nil)
	if err != nil {
		return fmt.Errorf("webdav delete: %w", err)
	}
	b.addAuth(req)
	resp, err := b.client.Do(req)
	if err != nil {
		return fmt.Errorf("webdav delete: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return ErrObjectNotFound
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("webdav delete: unexpected status %d", resp.StatusCode)
	}
	return nil
}

func (b *webDAVBackend) Head(ctx context.Context, key string) (*ObjectInfo, error) {
	targetURL, err := b.objectURL(key)
	if err != nil {
		return nil, fmt.Errorf("webdav head: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("webdav head: %w", err)
	}
	b.addAuth(req)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("webdav head: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrObjectNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("webdav head: unexpected status %d", resp.StatusCode)
	}
	return headersToInfo(key, resp.Header), nil
}

// List fetches all objects via PROPFIND and applies cursor pagination client-side.
func (b *webDAVBackend) List(ctx context.Context, prefix, cursor string, limit int) ([]*ObjectInfo, string, error) {
	if limit <= 0 {
		limit = 100
	}
	req, err := http.NewRequestWithContext(ctx, "PROPFIND", b.baseURL+"/", strings.NewReader(propfindAllProps))
	if err != nil {
		return nil, "", fmt.Errorf("webdav list: %w", err)
	}
	req.Header.Set("Depth", "1")
	req.Header.Set("Content-Type", "application/xml")
	b.addAuth(req)

	resp, err := b.client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("webdav list: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusMultiStatus {
		return nil, "", fmt.Errorf("webdav list: unexpected status %d", resp.StatusCode)
	}

	entries, err := parsePropfind(resp.Body, b.basePath, prefix)
	if err != nil {
		return nil, "", fmt.Errorf("webdav list: parse: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Key < entries[j].Key })

	start := 0
	if cursor != "" {
		for i, e := range entries {
			if e.Key > cursor {
				start = i
				break
			}
			start = len(entries)
		}
	}
	entries = entries[start:]

	var nextCursor string
	if len(entries) > limit {
		nextCursor = entries[limit-1].Key
		entries = entries[:limit]
	}
	return entries, nextCursor, nil
}

const propfindAllProps = `<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:"><D:prop>
<D:getcontentlength/><D:getcontenttype/><D:getetag/><D:getlastmodified/><D:resourcetype/>
</D:prop></D:propfind>`

type davMultistatus struct {
	XMLName   xml.Name      `xml:"DAV: multistatus"`
	Responses []davResponse `xml:"DAV: response"`
}

type davResponse struct {
	Href      string        `xml:"DAV: href"`
	Propstats []davPropstat `xml:"DAV: propstat"`
}

type davPropstat struct {
	Prop   davProp `xml:"DAV: prop"`
	Status string  `xml:"DAV: status"`
}

type davProp struct {
	ContentLength string     `xml:"DAV: getcontentlength"`
	ContentType   string     `xml:"DAV: getcontenttype"`
	ETag          string     `xml:"DAV: getetag"`
	LastModified  string     `xml:"DAV: getlastmodified"`
	ResourceType  davResType `xml:"DAV: resourcetype"`
}

type davResType struct {
	Collection []struct{} `xml:"DAV: collection"`
}

func (rt *davResType) isCollection() bool {
	return len(rt.Collection) > 0
}

func parsePropfind(body io.Reader, basePath, prefix string) ([]*ObjectInfo, error) {
	var ms davMultistatus
	if err := xml.NewDecoder(io.LimitReader(body, maxListXMLBytes)).Decode(&ms); err != nil {
		return nil, fmt.Errorf("decode propfind: %w", err)
	}
	infos := make([]*ObjectInfo, 0, len(ms.Responses))
	for _, dr := range ms.Responses {
		if dr.ResourceType().isCollection() {
			continue
		}
		key := keyFromHref(dr.Href, basePath)
		if key == "" {
			continue
		}
		if prefix != "" && !strings.HasPrefix(key, prefix) {
			continue
		}
		info := &ObjectInfo{Key: key}
		for _, ps := range dr.Propstats {
			if !strings.Contains(ps.Status, "200") {
				continue
			}
			p := ps.Prop
			if p.ContentLength != "" {
				if n, err := strconv.ParseInt(p.ContentLength, 10, 64); err == nil {
					info.Size = n
				}
			}
			info.ContentType = p.ContentType
			info.ETag = p.ETag
			if p.LastModified != "" {
				if t, err := http.ParseTime(p.LastModified); err == nil {
					info.UpdatedAt = t
				}
			}
		}
		infos = append(infos, info)
	}
	return infos, nil
}

func (dr *davResponse) ResourceType() *davResType {
	for _, ps := range dr.Propstats {
		return &ps.Prop.ResourceType
	}
	return &davResType{}
}

func keyFromHref(href, basePath string) string {
	u, err := url.Parse(href)
	if err != nil {
		return ""
	}
	p := u.Path
	if !strings.HasPrefix(p, basePath) {
		return ""
	}
	key := strings.TrimPrefix(p, basePath)
	if key == "" {
		return ""
	}
	key, _ = url.PathUnescape(key)
	return key
}

func headersToInfo(key string, h http.Header) *ObjectInfo {
	info := &ObjectInfo{
		Key:         key,
		ContentType: h.Get("Content-Type"),
		ETag:        h.Get("ETag"),
	}
	if cl := h.Get("Content-Length"); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil {
			info.Size = n
		}
	}
	if lm := h.Get("Last-Modified"); lm != "" {
		if t, err := http.ParseTime(lm); err == nil {
			info.UpdatedAt = t
		}
	}
	return info
}
