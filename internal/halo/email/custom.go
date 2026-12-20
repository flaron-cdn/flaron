package email

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"text/template"
)

const maxCustomRenderedBytes = 2 << 20 // 2 MiB cap on rendered custom JSON payload

type customTemplateData struct {
	To          string
	From        string
	FromAddress string
	FromName    string
	ReplyTo     string
	Subject     string
	HTML        string
	Text        string
	Tags        map[string]string
}

var customTemplateFuncs = template.FuncMap{
	"json": func(v any) (string, error) {
		b, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return string(b), nil
	},
}

func compileAndValidateCustomTemplate(raw string) (*template.Template, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("email: custom provider requires custom_body_template")
	}
	tmpl, err := template.New("custom_body").Funcs(customTemplateFuncs).Option("missingkey=error").Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("email: invalid custom_body_template: %w", err)
	}
	sample := customTemplateData{
		To:          "user@example.com",
		From:        "Example <noreply@example.com>",
		FromAddress: "noreply@example.com",
		FromName:    "Example",
		ReplyTo:     "support@example.com",
		Subject:     "Validation check",
		HTML:        "<p>Hello</p>",
		Text:        "Hello",
		Tags:        map[string]string{},
	}
	rendered, err := renderCustomJSON(tmpl, sample)
	if err != nil {
		return nil, fmt.Errorf("email: custom_body_template validation render failed: %w", err)
	}
	if !json.Valid(rendered) {
		return nil, errors.New("email: custom_body_template must render valid JSON")
	}
	return tmpl, nil
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.max {
		return 0, fmt.Errorf("rendered body exceeds %d bytes", l.max)
	}
	return l.buf.Write(p)
}

func renderCustomJSON(tmpl *template.Template, data customTemplateData) ([]byte, error) {
	lb := &limitedBuffer{max: maxCustomRenderedBytes}
	if err := tmpl.Execute(lb, data); err != nil {
		return nil, err
	}
	return lb.buf.Bytes(), nil
}

type customSender struct {
	cfg               ProviderConfig
	client            *http.Client
	endpointURL       string
	endpointHost      string
	tmpl              *template.Template
	allowInsecureHTTP bool
}

func newCustomSender(cfg ProviderConfig, client *http.Client, allowInsecureHTTP bool) (*customSender, error) {
	u, err := validateEndpointURL(cfg.CustomURL, allowInsecureHTTP)
	if err != nil {
		return nil, fmt.Errorf("email: invalid custom_url: %w", err)
	}
	tmpl, err := compileAndValidateCustomTemplate(cfg.CustomBodyTemplate)
	if err != nil {
		return nil, err
	}
	return &customSender{
		cfg:               cfg,
		client:            client,
		endpointURL:       u.String(),
		endpointHost:      u.Hostname(),
		tmpl:              tmpl,
		allowInsecureHTTP: allowInsecureHTTP,
	}, nil
}

func (s *customSender) Type() string { return ProviderCustom }

func (s *customSender) Send(ctx context.Context, msg Message) (*SendResult, error) {
	if err := validateMessage(msg); err != nil {
		return nil, err
	}
	if !s.allowInsecureHTTP {
		if err := validateResolvedHost(ctx, s.endpointHost); err != nil {
			return nil, err
		}
	}

	tags := msg.Tags
	if tags == nil {
		tags = map[string]string{}
	}
	rendered, err := renderCustomJSON(s.tmpl, customTemplateData{
		To:          strings.TrimSpace(msg.To),
		From:        formatFromHeader(s.cfg.FromName, s.cfg.FromAddress),
		FromAddress: strings.TrimSpace(s.cfg.FromAddress),
		FromName:    strings.TrimSpace(s.cfg.FromName),
		ReplyTo:     strings.TrimSpace(s.cfg.ReplyTo),
		Subject:     msg.Subject,
		HTML:        msg.HTMLBody,
		Text:        msg.TextBody,
		Tags:        tags,
	})
	if err != nil {
		return nil, fmt.Errorf("email: custom render body: %w", err)
	}
	if !json.Valid(rendered) {
		return nil, errors.New("email: custom rendered body is not valid JSON")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpointURL, bytes.NewReader(rendered))
	if err != nil {
		return nil, fmt.Errorf("email: custom build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range s.cfg.CustomHeaders {
		req.Header.Set(strings.TrimSpace(k), v)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("email: custom request failed: %w", sanitizeHTTPError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := readLimitedBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("email: custom read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("email: custom provider returned HTTP %d: %s", resp.StatusCode, extractProviderErrorMessage(respBody))
	}

	msgID := ""
	var parsed map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(respBody), &parsed); err == nil {
		for _, k := range []string{"id", "message_id", "MessageId", "messageId"} {
			if v, ok := parsed[k].(string); ok && strings.TrimSpace(v) != "" {
				msgID = strings.TrimSpace(v)
				break
			}
		}
	}

	return &SendResult{
		ProviderMessageID: msgID,
		ProviderType:      ProviderCustom,
		StatusCode:        resp.StatusCode,
	}, nil
}
