package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Request is one classification request: the system prompt and the user
// message holding the delimited data block.
type Request struct {
	System string
	User   string
}

// Completion is the raw answer of a backend. Content is not trusted: it is
// parsed by parseAnswer.
type Completion struct {
	Content        string
	TokensIn       int
	TokensInCached int // part of TokensIn served from the provider's cache
	TokensOut      int
}

// Backend sends one request to one model.
type Backend interface {
	Name() string
	Model() string
	Complete(ctx context.Context, r Request) (Completion, error)
	Cost(c Completion) float64
}

// HTTPError is a non-2xx answer of an API. RetryAfter is set for 429 when
// the server says how long to wait.
type HTTPError struct {
	Status     int
	RetryAfter time.Duration
	Body       string // first bytes only; may echo our input, never logged in full
}

func (e *HTTPError) Error() string { return fmt.Sprintf("http %d", e.Status) }

// errCoolingDown is returned without a request while a backend that said
// 429 waits out its Retry-After.
var errCoolingDown = errors.New("backend cooling down after HTTP 429")

const (
	maxResponseBytes = 1 << 20
	defaultMaxTokens = 400
	defaultTimeout   = 15 * time.Second
	maxCooldown      = 5 * time.Minute
	defaultCooldown  = 10 * time.Second
)

// openAIBackend speaks the OpenAI chat completions API, which Ollama
// (base URL http://host:11434/v1) and DeepSeek (https://api.deepseek.com)
// both implement.
type openAIBackend struct {
	cfg      BackendConfig
	client   *http.Client
	coolUnix atomic.Int64 // unix nanoseconds until which the backend is skipped
	now      func() time.Time
}

func newOpenAIBackend(cfg BackendConfig, client *http.Client) *openAIBackend {
	if client == nil {
		client = &http.Client{}
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.MaxTokens == 0 {
		cfg.MaxTokens = defaultMaxTokens
	}
	return &openAIBackend{cfg: cfg, client: client, now: time.Now}
}

// NewOpenAIBackend is the chat completions client for other packages that
// talk to a model (the page check plugin, the dashboard digest). apiKey may
// be empty; a nil client means a new http.Client. Defaults: 15 s timeout,
// 400 output tokens, a JSON object answer.
func NewOpenAIBackend(cfg BackendConfig, apiKey string, client *http.Client) Backend {
	cfg.apiKey = apiKey
	return newOpenAIBackend(cfg, client)
}

func (b *openAIBackend) Name() string  { return b.cfg.Name }
func (b *openAIBackend) Model() string { return b.cfg.Model }

func (b *openAIBackend) Cost(c Completion) float64 { return cost(b.cfg, c) }

func cost(cfg BackendConfig, c Completion) float64 {
	cached := min(c.TokensInCached, c.TokensIn)
	return (float64(c.TokensIn-cached)*cfg.PriceInput +
		float64(cached)*cfg.PriceInputCached +
		float64(c.TokensOut)*cfg.PriceOutput) / 1e6
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens         int `json:"prompt_tokens"`
		CompletionTokens     int `json:"completion_tokens"`
		PromptCacheHitTokens int `json:"prompt_cache_hit_tokens"` // DeepSeek
		PromptTokensDetails  struct {
			CachedTokens int `json:"cached_tokens"` // OpenAI style
		} `json:"prompt_tokens_details"`
	} `json:"usage"`
}

func (b *openAIBackend) requestBody(r Request) ([]byte, error) {
	body := map[string]any{}
	for k, v := range b.cfg.ExtraBody {
		body[k] = v
	}
	body["model"] = b.cfg.Model
	body["messages"] = []chatMessage{{Role: "system", Content: r.System}, {Role: "user", Content: r.User}}
	body["temperature"] = 0
	body["max_tokens"] = b.cfg.MaxTokens
	body["stream"] = false
	switch b.cfg.ResponseFormat {
	case "", "json_object":
		body["response_format"] = map[string]any{"type": "json_object"}
	case "json_schema":
		body["response_format"] = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name": "mail_verdict", "strict": true, "schema": json.RawMessage(AnswerSchema),
			},
		}
	}
	return json.Marshal(body)
}

func (b *openAIBackend) Complete(ctx context.Context, r Request) (Completion, error) {
	if until := b.coolUnix.Load(); until != 0 && b.now().UnixNano() < until {
		return Completion{}, errCoolingDown
	}
	body, err := b.requestBody(r)
	if err != nil {
		return Completion{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, b.cfg.Timeout)
	defer cancel()
	url := strings.TrimRight(b.cfg.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return Completion{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if b.cfg.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+b.cfg.apiKey)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return Completion{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return Completion{}, err
	}
	if len(data) > maxResponseBytes {
		return Completion{}, errors.New("response larger than 1 MiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		he := &HTTPError{Status: resp.StatusCode, Body: string(data[:min(len(data), 200)])}
		if resp.StatusCode == http.StatusTooManyRequests {
			he.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
			wait := he.RetryAfter
			if wait <= 0 {
				wait = defaultCooldown
			}
			b.coolUnix.Store(b.now().Add(min(wait, maxCooldown)).UnixNano())
		}
		return Completion{}, he
	}
	var cr chatResponse
	if err := json.Unmarshal(data, &cr); err != nil {
		return Completion{}, fmt.Errorf("decode chat response: %w", err)
	}
	c := Completion{
		TokensIn:       cr.Usage.PromptTokens,
		TokensOut:      cr.Usage.CompletionTokens,
		TokensInCached: max(cr.Usage.PromptCacheHitTokens, cr.Usage.PromptTokensDetails.CachedTokens),
	}
	if len(cr.Choices) == 0 {
		return c, errors.New("chat response has no choices")
	}
	if fr := cr.Choices[0].FinishReason; fr == "length" {
		return c, errors.New("answer cut off at max_tokens")
	}
	c.Content = cr.Choices[0].Message.Content
	return c, nil
}

func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && s >= 0 {
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return time.Until(t)
	}
	return 0
}
