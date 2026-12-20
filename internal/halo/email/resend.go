package email

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

const defaultResendBaseURL = "https://api.resend.com"

type resendSender struct {
	cfg         ProviderConfig
	client      *http.Client
	endpointURL string
}

func newResendSender(cfg ProviderConfig, client *http.Client, endpointOverride string, allowInsecureHTTP bool) (*resendSender, error) {
	base := defaultResendBaseURL
	if endpointOverride != "" {
		if _, err := validateEndpointURL(endpointOverride, allowInsecureHTTP); err != nil {
			return nil, fmt.Errorf("email: invalid resend endpoint override: %w", err)
		}
		base = endpointOverride
	}
	return &resendSender{
		cfg:         cfg,
		client:      client,
		endpointURL: base + "/emails",
	}, nil
}

func (s *resendSender) Type() string { return ProviderResend }

type resendTag struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type resendSendRequest struct {
	From    string            `json:"from"`
	To      []string          `json:"to"`
	Subject string            `json:"subject"`
	HTML    string            `json:"html,omitempty"`
	Text    string            `json:"text,omitempty"`
	ReplyTo string            `json:"reply_to,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Tags    []resendTag       `json:"tags,omitempty"`
}

func (s *resendSender) Send(ctx context.Context, msg Message) (*SendResult, error) {
	if err := validateMessage(msg); err != nil {
		return nil, err
	}

	payloadObj := resendSendRequest{
		From:    formatFromHeader(s.cfg.FromName, s.cfg.FromAddress),
		To:      []string{strings.TrimSpace(msg.To)},
		Subject: msg.Subject,
		HTML:    msg.HTMLBody,
		Text:    msg.TextBody,
		ReplyTo: strings.TrimSpace(s.cfg.ReplyTo),
	}
	if len(msg.Headers) > 0 {
		payloadObj.Headers = msg.Headers
	}
	if len(msg.Tags) > 0 {
		keys := make([]string, 0, len(msg.Tags))
		for k := range msg.Tags {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			payloadObj.Tags = append(payloadObj.Tags, resendTag{
				Name:  k,
				Value: msg.Tags[k],
			})
		}
	}

	payloadBytes, err := json.Marshal(payloadObj)
	if err != nil {
		return nil, fmt.Errorf("email: resend marshal payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpointURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, fmt.Errorf("email: resend build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(s.cfg.APIKey))
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("email: resend request failed: %w", sanitizeHTTPError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := readLimitedBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("email: resend read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("email: resend returned HTTP %d: %s", resp.StatusCode, extractProviderErrorMessage(respBody))
	}

	var out struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(respBody, &out)

	return &SendResult{
		ProviderMessageID: out.ID,
		ProviderType:      ProviderResend,
		StatusCode:        resp.StatusCode,
	}, nil
}
