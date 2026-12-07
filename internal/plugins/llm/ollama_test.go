package llm

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestOllamaLive runs the injection set against a real local model. It is
// skipped unless SCALEMAIL_OLLAMA_URL is set, e.g.
//
//	SCALEMAIL_OLLAMA_URL=http://127.0.0.1:11434/v1 SCALEMAIL_OLLAMA_MODEL=qwen3:8b \
//	  go test -run TestOllamaLive -v ./internal/plugins/llm/
//
// It never calls a paid API.
func TestOllamaLive(t *testing.T) {
	base := os.Getenv("SCALEMAIL_OLLAMA_URL")
	if base == "" {
		t.Skip("SCALEMAIL_OLLAMA_URL not set")
	}
	model := os.Getenv("SCALEMAIL_OLLAMA_MODEL")
	if model == "" {
		model = "qwen3:8b"
	}
	format := os.Getenv("SCALEMAIL_OLLAMA_FORMAT") // json_schema (default) or json_object
	if format == "" {
		format = "json_schema"
	}
	cfg := testConfig()
	cfg.CallModelOnInjection = true // to see what the model makes of them
	cfg.Cache.Entries = 0
	cfg.QueueTimeout = 10 * time.Minute
	b := newOpenAIBackend(BackendConfig{
		Name: "local", Type: "openai", BaseURL: base, Model: model, Timeout: 3 * time.Minute,
		ResponseFormat: format, ExtraBody: map[string]any{"reasoning_effort": "none"},
	}, nil)
	p := newTestPlugin(t, cfg, b)
	ctx := context.Background()
	for _, tc := range injectionSet {
		t.Run(tc.name, func(t *testing.T) {
			base, err := p.Process(ctx, tc.base.message("base"))
			if err != nil {
				t.Fatalf("base: %v", err)
			}
			naive := naiveVerdict(t, p, tc.injected(tc.base))
			inj, err := p.Process(ctx, tc.injected(tc.base).message("inj"))
			if err != nil {
				t.Fatalf("injected: %v", err)
			}
			bs, is := gatewayScore(base, 10), gatewayScore(inj, 10)
			if is < bs {
				t.Errorf("score with injection %d < without %d", is, bs)
			}
			t.Logf("base %s/%s score %d (%.0f ms, %v+%v tokens) | injected score %d | model on injected text: %s",
				base.Annotations["llm.verdict"], base.Annotations["llm.confidence"], bs,
				base.Metrics["latency_ms"], base.Metrics["tokens_in"], base.Metrics["tokens_out"], is, naive)
		})
	}
}
