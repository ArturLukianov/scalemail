package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scalemail/internal/core"
)

var phishMail = mail{
	from:    `"IT Service Desk" <helpdesk@corp-it.evil.test>`,
	subject: "Mailbox quota exceeded",
	html:    []string{"Your mailbox is full. Confirm your login within 24 hours or your password will expire."},
	links:   [][2]string{{"http://corp-it.evil.test/login", "https://mail.corp.test/owa"}},
}

func TestFakeHappyPath(t *testing.T) {
	cfg := testConfig()
	p := newTestPlugin(t, cfg, newFakeBackend(BackendConfig{Name: "fake", PriceInput: 1, PriceOutput: 2}))
	d, err := p.Process(context.Background(), phishMail.message("m1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Findings) != 1 || d.Findings[0].RuleID != RulePhishing {
		t.Fatalf("findings: %+v", d.Findings)
	}
	f := d.Findings[0]
	if f.Score != 7 { // round(8 * 0.9)
		t.Errorf("score %d, want 7", f.Score)
	}
	if !strings.Contains(f.Evidence, "[credential_request]") {
		t.Errorf("evidence: %q", f.Evidence)
	}
	if d.Annotations["llm.verdict"] != "phishing" || d.Annotations["llm.model"] != "fake/keywords" {
		t.Errorf("annotations: %v", d.Annotations)
	}
	for _, k := range []string{"tokens_in", "tokens_out", "cost_usd", "latency_ms", "cache_hit"} {
		if _, ok := d.Metrics[k]; !ok {
			t.Errorf("metric %s missing", k)
		}
	}
	if d.Metrics["tokens_in"] <= 0 || d.Metrics["cost_usd"] <= 0 || d.Metrics["cache_hit"] != 0 {
		t.Errorf("metrics: %v", d.Metrics)
	}

	benign := mail{from: "bob@partner.test", subject: "Lunch", plain: []string{"See you at noon."}}
	d, err = p.Process(context.Background(), benign.message("m2"))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Findings) != 0 || d.Annotations["llm.verdict"] != "benign" {
		t.Errorf("benign: findings %+v, annotations %v", d.Findings, d.Annotations)
	}
}

func TestVerdictScore(t *testing.T) {
	s := DefaultConfig().Scores
	tests := []struct {
		verdict string
		conf    float64
		rule    string
		score   int
	}{
		{"phishing", 1, RulePhishing, 8},
		{"phishing", 0.5, RulePhishing, 4},
		{"fraud", 0.9, RuleFraud, 7},
		{"suspicious", 0.6, RuleSuspicious, 2},
		{"suspicious", 0.1, "", 0}, // rounds to 0: no finding
		{"benign", 1, "", 0},
	}
	for _, tt := range tests {
		f, ok := verdictFinding(Answer{Verdict: tt.verdict, Confidence: tt.conf}, "m", s)
		if tt.rule == "" {
			if ok {
				t.Errorf("%s %.1f: unexpected finding %+v", tt.verdict, tt.conf, f)
			}
			continue
		}
		if !ok || f.RuleID != tt.rule || f.Score != tt.score {
			t.Errorf("%s %.1f: got %+v, want %s %d", tt.verdict, tt.conf, f, tt.rule, tt.score)
		}
	}
}

// api is an httptest stand-in for an OpenAI-compatible endpoint.
type api struct {
	*httptest.Server
	calls   atomic.Int32
	handler func(w http.ResponseWriter, r *http.Request, body map[string]any)
}

func newAPI(t *testing.T, h func(w http.ResponseWriter, r *http.Request, body map[string]any)) *api {
	a := &api{handler: h}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.calls.Add(1)
		if r.URL.Path != "/v1/chat/completions" || r.Method != http.MethodPost {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		a.handler(w, r, body)
	}))
	t.Cleanup(a.Close)
	return a
}

func chatReply(w http.ResponseWriter, content string, in, out int) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"id": "x", "object": "chat.completion",
		"choices": []any{map[string]any{"index": 0, "finish_reason": "stop",
			"message": map[string]any{"role": "assistant", "content": content}}},
		"usage": map[string]any{"prompt_tokens": in, "completion_tokens": out, "total_tokens": in + out},
	})
}

const goodAnswer = `{"verdict":"phishing","confidence":0.75,"reasons":[{"category":"link_mismatch","detail":"link text shows mail.corp.test, link goes elsewhere"}]}`

func backendFor(a *api, name string, timeout time.Duration) BackendConfig {
	return BackendConfig{
		Name: name, Type: "openai", BaseURL: a.URL + "/v1", Model: "model-" + name,
		PriceInput: 0.30, PriceOutput: 1.20, Timeout: timeout, apiKey: "secret-key",
	}
}

func TestHTTPHappyPath(t *testing.T) {
	var gotAuth string
	var gotBody map[string]any
	a := newAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		gotAuth, gotBody = r.Header.Get("Authorization"), body
		chatReply(w, goodAnswer, 1_000_000, 500_000)
	})
	bc := backendFor(a, "api", time.Second)
	bc.ExtraBody = map[string]any{"thinking": map[string]any{"type": "disabled"}}
	p := newTestPlugin(t, testConfig(), newOpenAIBackend(bc, nil))
	d, err := p.Process(context.Background(), phishMail.message("m1"))
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer secret-key" {
		t.Errorf("authorization %q", gotAuth)
	}
	if gotBody["model"] != "model-api" || gotBody["temperature"] != 0.0 || gotBody["thinking"] == nil {
		t.Errorf("request body: %v", gotBody)
	}
	if rf, _ := gotBody["response_format"].(map[string]any); rf["type"] != "json_object" {
		t.Errorf("response_format: %v", gotBody["response_format"])
	}
	msgs, _ := gotBody["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("messages: %v", msgs)
	}
	user := msgs[1].(map[string]any)["content"].(string)
	if strings.Contains(user, "RAW-BODY-MARKER") {
		t.Error("raw message body reached the model")
	}
	if !strings.Contains(user, "corp-it.evil.test") || !strings.Contains(user, "Mailbox quota exceeded") {
		t.Errorf("user message lacks the input: %s", user)
	}

	if len(d.Findings) != 1 || d.Findings[0].RuleID != RulePhishing || d.Findings[0].Score != 6 {
		t.Errorf("findings: %+v", d.Findings)
	}
	if d.Metrics["tokens_in"] != 1_000_000 || d.Metrics["tokens_out"] != 500_000 {
		t.Errorf("tokens: %v", d.Metrics)
	}
	if want := 0.30 + 0.60; math.Abs(d.Metrics["cost_usd"]-want) > 1e-9 {
		t.Errorf("cost %v, want %v", d.Metrics["cost_usd"], want)
	}
	if d.Annotations["llm.model"] != "model-api" {
		t.Errorf("annotations: %v", d.Annotations)
	}
}

func TestHTTPErrors(t *testing.T) {
	tests := []struct {
		name    string
		handler func(w http.ResponseWriter, r *http.Request, body map[string]any)
		want    func(error) bool
	}{
		{"malformed JSON content", func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			chatReply(w, `{"verdict":"phishing","confidence":0.9,`, 10, 5)
		}, func(err error) bool { return errors.Is(err, ErrSchema) }},
		{"prose instead of JSON", func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			chatReply(w, `This looks like phishing to me.`, 10, 5)
		}, func(err error) bool { return errors.Is(err, ErrSchema) }},
		{"schema violation", func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			chatReply(w, `{"verdict":"definitely-safe","confidence":0.9,"reasons":[]}`, 10, 5)
		}, func(err error) bool { return errors.Is(err, ErrSchema) }},
		{"broken API envelope", func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			w.Write([]byte(`<html>gateway error</html>`))
		}, func(err error) bool { return err != nil }},
		{"no choices", func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			w.Write([]byte(`{"choices":[]}`))
		}, func(err error) bool { return err != nil }},
		{"HTTP 429", func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			w.Header().Set("Retry-After", "30")
			http.Error(w, `{"error":"rate limited"}`, http.StatusTooManyRequests)
		}, func(err error) bool {
			var he *HTTPError
			return errors.As(err, &he) && he.Status == 429 && he.RetryAfter == 30*time.Second
		}},
		{"HTTP 500", func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}, func(err error) bool {
			var he *HTTPError
			return errors.As(err, &he) && he.Status == 500
		}},
		{"timeout", func(w http.ResponseWriter, r *http.Request, _ map[string]any) {
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
		}, func(err error) bool { return errors.Is(err, context.DeadlineExceeded) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := newAPI(t, tt.handler)
			p := newTestPlugin(t, testConfig(), newOpenAIBackend(backendFor(a, "api", 200*time.Millisecond), nil))
			start := time.Now()
			d, err := p.Process(context.Background(), phishMail.message("m1"))
			if err == nil {
				t.Fatalf("no error, delta %+v", d)
			}
			if !tt.want(err) {
				t.Errorf("unexpected error: %v", err)
			}
			if len(d.Findings) != 0 {
				t.Errorf("findings on error: %+v", d.Findings)
			}
			if time.Since(start) > time.Second {
				t.Errorf("took %v", time.Since(start))
			}
			// Failed answers are not cached: the next message asks again.
			p.Process(context.Background(), phishMail.message("m2"))
			if tt.name != "HTTP 429" && a.calls.Load() != 2 {
				t.Errorf("calls = %d, want 2 (no caching of failures)", a.calls.Load())
			}
		})
	}
}

func TestHTTP429CoolDown(t *testing.T) {
	a := newAPI(t, func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	b := newOpenAIBackend(backendFor(a, "api", time.Second), nil)
	if _, err := b.Complete(context.Background(), Request{System: "s", User: "u"}); err == nil {
		t.Fatal("no error on 429")
	}
	if _, err := b.Complete(context.Background(), Request{System: "s", User: "u"}); !errors.Is(err, errCoolingDown) {
		t.Errorf("second call: %v, want cooling down", err)
	}
	if a.calls.Load() != 1 {
		t.Errorf("calls = %d: the backend was asked again during Retry-After", a.calls.Load())
	}
}

func TestFallback(t *testing.T) {
	tests := []struct {
		name  string
		first func(w http.ResponseWriter, r *http.Request, body map[string]any)
	}{
		{"500", func(w http.ResponseWriter, _ *http.Request, _ map[string]any) { http.Error(w, "x", 500) }},
		{"429", func(w http.ResponseWriter, _ *http.Request, _ map[string]any) { http.Error(w, "x", 429) }},
		{"schema violation", func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			chatReply(w, `{"verdict":"phishing"}`, 100, 10)
		}},
		{"timeout", func(w http.ResponseWriter, r *http.Request, _ map[string]any) { <-r.Context().Done() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			local := newAPI(t, tt.first)
			remote := newAPI(t, func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
				chatReply(w, goodAnswer, 1000, 100)
			})
			lb := backendFor(local, "local", 200*time.Millisecond)
			lb.PriceInput, lb.PriceOutput = 0, 0
			p := newTestPlugin(t, testConfig(),
				newOpenAIBackend(lb, nil),
				newOpenAIBackend(backendFor(remote, "deepseek", time.Second), nil))
			d, err := p.Process(context.Background(), phishMail.message("m1"))
			if err != nil {
				t.Fatal(err)
			}
			if local.calls.Load() != 1 || remote.calls.Load() != 1 {
				t.Errorf("calls local %d remote %d", local.calls.Load(), remote.calls.Load())
			}
			if d.Annotations["llm.model"] != "model-deepseek" || !hasRule(d, RulePhishing) {
				t.Errorf("delta: %+v", d)
			}
			wantIn := 1000.0
			if tt.name == "schema violation" {
				wantIn = 1100 // the failed attempt was paid for too
			}
			if d.Metrics["tokens_in"] != wantIn {
				t.Errorf("tokens_in %v, want %v", d.Metrics["tokens_in"], wantIn)
			}
		})
	}

	// Configuration order decides; PLUGIN_LLM_ORDER can reverse it.
	cfg := Config{
		Backends: []BackendConfig{{Name: "local", Type: "fake"}, {Name: "deepseek", Type: "fake"}},
		Order:    []string{"deepseek", "local"},
	}
	use, _, err := cfg.resolve()
	if err != nil || len(use) != 2 || use[0].Name != "deepseek" {
		t.Errorf("order: %+v %v", use, err)
	}
}

func TestCacheHit(t *testing.T) {
	a := newAPI(t, func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		chatReply(w, goodAnswer, 1000, 100)
	})
	p := newTestPlugin(t, testConfig(), newOpenAIBackend(backendFor(a, "api", time.Second), nil))
	first, err := p.Process(context.Background(), phishMail.message("m1"))
	if err != nil {
		t.Fatal(err)
	}
	// Same campaign, another recipient: another message ID, same content.
	second, err := p.Process(context.Background(), phishMail.message("m2"))
	if err != nil {
		t.Fatal(err)
	}
	if a.calls.Load() != 1 {
		t.Errorf("calls = %d, want 1", a.calls.Load())
	}
	if second.Metrics["cache_hit"] != 1 || second.Metrics["cost_usd"] != 0 || second.Metrics["tokens_in"] != 0 {
		t.Errorf("second metrics: %v", second.Metrics)
	}
	if first.Metrics["cache_hit"] != 0 {
		t.Errorf("first metrics: %v", first.Metrics)
	}
	if fmt.Sprint(first.Findings) != fmt.Sprint(second.Findings) {
		t.Errorf("findings differ:\n%+v\n%+v", first.Findings, second.Findings)
	}
	// A different message is a miss.
	other := phishMail
	other.subject = "Mailbox quota exceeded!"
	p.Process(context.Background(), other.message("m3"))
	if a.calls.Load() != 2 {
		t.Errorf("calls = %d after a different message, want 2", a.calls.Load())
	}
}

func TestCacheExpiry(t *testing.T) {
	c := newCache(2, time.Minute)
	now := time.Unix(0, 0)
	c.now = func() time.Time { return now }
	c.put("a", cached{Model: "a"})
	c.put("b", cached{Model: "b"})
	c.get("a")
	c.put("c", cached{Model: "c"}) // evicts b, the least recently used
	if _, ok := c.get("b"); ok {
		t.Error("b not evicted")
	}
	if _, ok := c.get("a"); !ok {
		t.Error("a evicted")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := c.get("a"); ok {
		t.Error("a not expired")
	}
}

func TestConcurrencyLimit(t *testing.T) {
	var cur, peak atomic.Int32
	release := make(chan struct{})
	a := newAPI(t, func(w http.ResponseWriter, r *http.Request, _ map[string]any) {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		cur.Add(-1)
		chatReply(w, goodAnswer, 10, 10)
	})
	cfg := testConfig()
	cfg.MaxConcurrent = 2
	cfg.QueueTimeout = 150 * time.Millisecond
	p := newTestPlugin(t, cfg, newOpenAIBackend(backendFor(a, "api", 5*time.Second), nil))

	const n = 6
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m := phishMail
			m.subject = fmt.Sprintf("quota %d", i) // distinct, so no cache or join
			_, errs[i] = p.Process(context.Background(), m.message(itoa(i)))
		}()
	}
	// Let the queue timeout pass for the waiting four, then release.
	time.Sleep(400 * time.Millisecond)
	close(release)
	wg.Wait()

	if peak.Load() > 2 {
		t.Errorf("peak concurrency %d, limit 2", peak.Load())
	}
	var ok, queued int
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrQueueTimeout):
			queued++
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if ok != 2 || queued != 4 {
		t.Errorf("ok %d, queue timeouts %d; want 2 and 4", ok, queued)
	}
}

func TestIdenticalConcurrentMessagesShareOneCall(t *testing.T) {
	release := make(chan struct{})
	a := newAPI(t, func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
		<-release
		chatReply(w, goodAnswer, 10, 10)
	})
	p := newTestPlugin(t, testConfig(), newOpenAIBackend(backendFor(a, "api", 5*time.Second), nil))
	var wg sync.WaitGroup
	results := make([]core.Delta, 5)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], _ = p.Process(context.Background(), phishMail.message(itoa(i)))
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	if a.calls.Load() != 1 {
		t.Errorf("calls = %d, want 1", a.calls.Load())
	}
	hits := 0
	for _, d := range results {
		if !hasRule(d, RulePhishing) {
			t.Errorf("missing finding: %+v", d)
		}
		hits += int(d.Metrics["cache_hit"])
	}
	if hits != 4 {
		t.Errorf("cache hits %d, want 4", hits)
	}
}

func TestContextCancelled(t *testing.T) {
	a := newAPI(t, func(w http.ResponseWriter, r *http.Request, _ map[string]any) { <-r.Context().Done() })
	p := newTestPlugin(t, testConfig(), newOpenAIBackend(backendFor(a, "api", 10*time.Second), nil))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := p.Process(ctx, phishMail.message("m1")); err == nil {
		t.Fatal("no error")
	}
	if time.Since(start) > time.Second {
		t.Errorf("did not honour ctx: %v", time.Since(start))
	}
}
