package email

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const defaultMailgunBaseURL = "https://api.mailgun.net"

type mailgunSender struct {
	cfg               ProviderConfig
	client            *http.Client
	endpointURL       string
	endpointHost      string
	allowInsecureHTTP bool
}

func validateMailgunDomain(domain string) error {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return errors.New("email: mailgun requires mailgun_domain")
	}
	if err := rejectHeaderInjection("mailgun_domain", domain); err != nil {
		return err
	}
	if strings.ContainsAny(domain, "/\\?# \t@:") || !strings.Contains(domain, ".") {
		return fmt.Errorf("email: invalid mailgun_domain %q", domain)
	}
	return nil
}

func newMailgunSender(cfg ProviderConfig, client *http.Client, allowInsecureHTTP bool) (*mailgunSender, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.MailgunBaseURL), "/")
	if base == "" {
		base = defaultMailgunBaseURL
	}
	u, err := validateEndpointURL(base, allowInsecureHTTP)
	if err != nil {
		return nil, fmt.Errorf("email: invalid mailgun_base_url: %w", err)
	}
	domain := strings.TrimSpace(cfg.MailgunDomain)
	endpoint := fmt.Sprintf("%s/v3/%s/messages", base, url.PathEscape(domain))
	return &mailgunSender{
		cfg:               cfg,
		client:            client,
		endpointURL:       endpoint,
		endpointHost:      u.Hostname(),
		allowInsecureHTTP: allowInsecureHTTP,
	}, nil
}

func (s *mailgunSender) Type() string { return ProviderMailgun }

func (s *mailgunSender) Send(ctx context.Context, msg Message) (*SendResult, error) {
	if err := validateMessage(msg); err != nil {
		return nil, err
	}
	if !s.allowInsecureHTTP {
		if err := validateResolvedHost(ctx, s.endpointHost); err != nil {
			return nil, err
		}
	}

	form := url.Values{}
	form.Set("from", formatFromHeader(s.cfg.FromName, s.cfg.FromAddress))
	form.Set("to", strings.TrimSpace(msg.To))
	form.Set("subject", msg.Subject)
	if msg.HTMLBody != "" {
		form.Set("html", msg.HTMLBody)
	}
	if msg.TextBody != "" {
		form.Set("text", msg.TextBody)
	}
	if replyTo := strings.TrimSpace(s.cfg.ReplyTo); replyTo != "" {
		form.Set("h:Reply-To", replyTo)
	}
	for k, v := range msg.Headers {
		form.Set("h:"+strings.TrimSpace(k), v)
	}
	for k, v := range msg.Tags {
		form.Set("v:"+strings.TrimSpace(k), v)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpointURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("email: mailgun build request: %w", err)
	}
	req.SetBasicAuth("api", strings.TrimSpace(s.cfg.APIKey))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("email: mailgun request failed: %w", sanitizeHTTPError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := readLimitedBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("email: mailgun read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("email: mailgun returned HTTP %d: %s", resp.StatusCode, extractProviderErrorMessage(respBody))
	}

	var out struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(respBody, &out)

	return &SendResult{
		ProviderMessageID: out.ID,
		ProviderType:      ProviderMailgun,
		StatusCode:        resp.StatusCode,
	}, nil
}
