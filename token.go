package hankoadk

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
)

const (
	accessTokenType    = "urn:ietf:params:oauth:token-type:access_token"
	jwtBearerAssertion = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	maxAssertionBytes  = 64 * 1024
)

// ClientSecretSource resolves the current server-side credential on each grant.
type ClientSecretSource func(context.Context) (string, error)

// ClientAssertionSource resolves a fresh signed client assertion on each grant,
// such as a projected Kubernetes service-account token for a federated client.
type ClientAssertionSource func(context.Context) (string, error)

// FileClientAssertion re-reads a projected token on each grant so kubelet rotation applies.
func FileClientAssertion(path string) ClientAssertionSource {
	return func(context.Context) (string, error) {
		file, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("read Hanko client assertion")
		}
		defer func() { _ = file.Close() }()
		data, err := io.ReadAll(io.LimitReader(file, maxAssertionBytes+1))
		if err != nil || len(data) > maxAssertionBytes {
			return "", fmt.Errorf("read Hanko client assertion")
		}
		return strings.TrimSpace(string(data)), nil
	}
}

// TokenClientOptions configures backend token requests, without persisting secrets.
// A client authenticates with exactly one of a client secret or a client assertion.
type TokenClientOptions struct {
	HTTPClient      *http.Client
	ClientSecret    ClientSecretSource
	ClientAssertion ClientAssertionSource
}

// TokenError reports a refused grant with only the bounded OAuth error code and
// reason, such as the bounded-delegation "task_policy_denied"; never the response body.
type TokenError struct {
	Status int
	Code   string
	Reason string
}

func (e *TokenError) Error() string {
	message := fmt.Sprintf("hanko token request returned status %d", e.Status)
	if e.Code != "" {
		message += ": " + e.Code
	}
	if e.Reason != "" {
		message += " (" + e.Reason + ")"
	}
	return message
}

var oauthErrorCode = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// TokenSet deliberately excludes refresh tokens, ID tokens and provider extensions.
// Resource servers must independently verify AccessToken with their own audience.
type TokenSet struct {
	AccessToken     string `json:"access_token"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	Scope           string `json:"scope,omitempty"`
	IssuedTokenType string `json:"issued_token_type,omitempty"`
}

// TokenExchange requests explicit scopes and audience. Bounded-delegation policy
// is enforced by the issuer, not by constructing this request.
type TokenExchange struct {
	SubjectToken string
	Audience     string
	Scopes       []string
	ActorToken   string
	// TaskContext is the single-use task approval reference, for audiences under
	// the task-bound bounded-delegation profile. It requires an ActorToken.
	TaskContext string
}

// TokenClient performs client-credentials and RFC 8693 grants through Hanko.
type TokenClient struct {
	config  ClientConfig
	options TokenClientOptions
}

// NewTokenClient validates the exact Hanko issuer and client identity.
func NewTokenClient(config ClientConfig, options TokenClientOptions) (*TokenClient, error) {
	config, err := NormalizeClientConfig(config)
	if err != nil {
		return nil, err
	}
	secret := config.ClientSecret != "" || options.ClientSecret != nil
	if secret == (options.ClientAssertion != nil) {
		return nil, fmt.Errorf("hanko backend grants require exactly one of a client secret or a client assertion")
	}
	return &TokenClient{config: config, options: options}, nil
}

// ClientCredentials acquires a short-lived service identity token.
func (c *TokenClient) ClientCredentials(ctx context.Context, scopes []string) (TokenSet, error) {
	scope, err := scopeValue(scopes)
	if err != nil {
		return TokenSet{}, err
	}
	return c.request(ctx, url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}, false)
}

// ExchangeToken exchanges a subject token, optionally with an explicit actor.
func (c *TokenClient) ExchangeToken(ctx context.Context, exchange TokenExchange) (TokenSet, error) {
	if strings.TrimSpace(exchange.SubjectToken) == "" || strings.TrimSpace(exchange.Audience) == "" || len(exchange.Scopes) == 0 {
		return TokenSet{}, fmt.Errorf("hanko token exchange requires a subject token, audience and explicit scopes")
	}
	scope, err := scopeValue(exchange.Scopes)
	if err != nil {
		return TokenSet{}, err
	}
	body := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {exchange.SubjectToken}, "subject_token_type": {accessTokenType}, "requested_token_type": {accessTokenType}, "audience": {exchange.Audience}, "scope": {scope}}
	if exchange.ActorToken != "" {
		if strings.TrimSpace(exchange.ActorToken) == "" {
			return TokenSet{}, fmt.Errorf("hanko actor token is empty")
		}
		body.Set("actor_token", exchange.ActorToken)
		body.Set("actor_token_type", accessTokenType)
	}
	if exchange.TaskContext != "" {
		if exchange.ActorToken == "" || strings.TrimSpace(exchange.TaskContext) != exchange.TaskContext || len(exchange.TaskContext) > 1024 {
			return TokenSet{}, fmt.Errorf("hanko task context requires an actor token and a bounded reference")
		}
		body.Set("task_context", exchange.TaskContext)
	}
	return c.request(ctx, body, true)
}

func (c *TokenClient) authenticate(ctx context.Context, body url.Values) error {
	body.Set("client_id", c.config.ClientID)
	if c.options.ClientAssertion != nil {
		assertion, err := c.options.ClientAssertion(ctx)
		if err != nil {
			return fmt.Errorf("resolve Hanko client assertion: %w", err)
		}
		if assertion = strings.TrimSpace(assertion); assertion == "" || len(assertion) > maxAssertionBytes {
			return fmt.Errorf("hanko backend grants require a client assertion")
		}
		body.Set("client_assertion_type", jwtBearerAssertion)
		body.Set("client_assertion", assertion)
		return nil
	}
	secret := c.config.ClientSecret
	if c.options.ClientSecret != nil {
		var err error
		secret, err = c.options.ClientSecret(ctx)
		if err != nil {
			return fmt.Errorf("resolve Hanko client secret: %w", err)
		}
	}
	if strings.TrimSpace(secret) == "" {
		return fmt.Errorf("hanko backend grants require a client secret")
	}
	body.Set("client_secret", strings.TrimSpace(secret))
	return nil
}

func (c *TokenClient) request(ctx context.Context, body url.Values, exchange bool) (TokenSet, error) {
	if err := c.authenticate(ctx, body); err != nil {
		return TokenSet{}, err
	}
	options := &DiscoveryOptions{HTTPClient: c.options.HTTPClient}
	metadata, err := Discover(ctx, c.config.Issuer, options)
	if err != nil {
		return TokenSet{}, err
	}
	endpoint, err := validateMetadataEndpoint(metadata.TokenEndpoint, "token_endpoint", c.config.Issuer, options)
	if err != nil {
		return TokenSet{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body.Encode()))
	if err != nil {
		return TokenSet{}, fmt.Errorf("create Hanko token request")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := httpClient(options).Do(request)
	if err != nil {
		return TokenSet{}, fmt.Errorf("call Hanko token endpoint: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return TokenSet{}, tokenError(response)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxDiscoveryDocumentBytes+1))
	if err != nil || len(data) > maxDiscoveryDocumentBytes {
		return TokenSet{}, fmt.Errorf("hanko token response exceeds its limit or cannot be read")
	}
	var token TokenSet
	if err := json.Unmarshal(data, &token); err != nil {
		return TokenSet{}, fmt.Errorf("invalid Hanko access-token response")
	}
	// encoding/json otherwise accepts JSON null into a string as its zero value.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return TokenSet{}, fmt.Errorf("invalid Hanko access-token response")
	}
	if scope, present := fields["scope"]; present && (len(scope) == 0 || scope[0] != '"') {
		return TokenSet{}, fmt.Errorf("invalid Hanko access-token response")
	}
	if strings.TrimSpace(token.AccessToken) == "" || !strings.EqualFold(token.TokenType, "Bearer") || token.ExpiresIn < 1 || token.ExpiresIn > 3600 || (exchange && token.IssuedTokenType != accessTokenType) {
		return TokenSet{}, fmt.Errorf("invalid Hanko access-token response")
	}
	token.TokenType = "Bearer"
	if !exchange {
		token.IssuedTokenType = ""
	}
	return token, nil
}

func scopeValue(scopes []string) (string, error) {
	unique := make([]string, 0, len(scopes))
	seen := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		if scope == "" {
			return "", fmt.Errorf("invalid Hanko OAuth scope")
		}
		for _, ch := range scope {
			if ch < 33 || ch > 126 || ch == '"' || ch == '\\' {
				return "", fmt.Errorf("invalid Hanko OAuth scope")
			}
		}
		if !seen[scope] {
			unique = append(unique, scope)
			seen[scope] = true
		}
	}
	return strings.Join(unique, " "), nil
}

// tokenError keeps only well-formed OAuth codes so provider text never escapes.
func tokenError(response *http.Response) error {
	failure := &TokenError{Status: response.StatusCode}
	var body struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err == nil && json.Unmarshal(data, &body) == nil && oauthErrorCode.MatchString(body.Error) {
		failure.Code = body.Error
		if oauthErrorCode.MatchString(body.Description) {
			failure.Reason = body.Description
		}
	}
	return failure
}
