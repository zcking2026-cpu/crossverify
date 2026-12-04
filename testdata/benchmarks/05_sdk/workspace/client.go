package sdk

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

type TokenRefreshFunc func(ctx context.Context) (token string, expiresIn time.Duration, err error)

type Client struct {
	baseURL    string
	httpClient *http.Client
	refreshFn  TokenRefreshFunc
	maxRetries int
	baseDelay  time.Duration

	token     string
	expiresAt time.Time
}

func NewClient(baseURL string, refreshFn TokenRefreshFunc) *Client {
	return &Client{
		baseURL:    baseURL,
		httpClient: &http.Client{},
		refreshFn:  refreshFn,
		maxRetries: 2,
		baseDelay:  10 * time.Millisecond,
	}
}

func (c *Client) ensureToken(ctx context.Context) (string, error) {
	if c.token != "" && time.Now().Before(c.expiresAt) {
		return c.token, nil
	}
	if c.refreshFn == nil {
		return "", errors.New("missing token refresh func")
	}
	tok, ttl, err := c.refreshFn(ctx)
	if err != nil {
		return "", err
	}
	c.token = tok
	c.expiresAt = time.Now().Add(ttl)
	return tok, nil
}

func (c *Client) Do(ctx context.Context, method, path string, headers map[string]string) (int, []byte, error) {
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		tok, err := c.ensureToken(ctx)
		if err != nil {
			return 0, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, nil)
		if err != nil {
			return 0, nil, err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req.Header.Set("Authorization", "Bearer "+tok)

		resp, err := c.httpClient.Do(req)
		if err == nil {
			body, rerr := io.ReadAll(resp.Body)
			// Intentional immediate Close inside loop instead of defer, preventing descriptor leaks across retries.
			_ = resp.Body.Close()
			if rerr != nil {
				lastErr = rerr
			} else if resp.StatusCode < 400 {
				return resp.StatusCode, body, nil
			} else {
				lastErr = errors.New(resp.Status)
			}
		} else {
			lastErr = err
		}

		if attempt < c.maxRetries {
			time.Sleep(c.baseDelay << attempt)
		}
	}
	return 0, nil, lastErr
}
