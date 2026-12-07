package milter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/d--j/go-milter"
	"gopkg.in/yaml.v3"

	"scalemail/internal/config"
	"scalemail/internal/core"
	"scalemail/internal/pipeline"
	"scalemail/internal/plugins"
	"scalemail/internal/plugins/debug"
)

type memRecorder struct {
	mu      sync.Mutex
	results []*core.Result
}

func (r *memRecorder) Record(_ context.Context, res *core.Result) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.results = append(r.results, res)
	return nil
}

func (r *memRecorder) last(t *testing.T) *core.Result {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.results) == 0 {
		t.Fatal("nothing recorded")
	}
	return r.results[len(r.results)-1]
}

type failing struct{}

func (failing) Info() core.PluginInfo { return core.PluginInfo{Name: "failing"} }
func (failing) Process(_ context.Context, m *core.Message) (core.Delta, error) {
	if m.Header().Get("X-Fail") != "" {
		return core.Delta{}, errors.New("asked to fail")
	}
	return core.Delta{Annotations: map[string]string{"header:Authentication-Results": "mx.corp.test; none"}}, nil
}

type harness struct {
	addr  string
	rec   *memRecorder
	qdir  string
	srv   *Server
	errCh chan error
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func start(t *testing.T, proc Processor) *harness {
	t.Helper()
	return startWith(t, proc, nil)
}

// startWith is start with a hook that may change the server configuration.
func startWith(t *testing.T, proc Processor, adjust func(*Config)) *harness {
	t.Helper()
	h := &harness{rec: &memRecorder{}, qdir: t.TempDir(), errCh: make(chan error, 1)}
	if proc == nil {
		dbg, err := plugins.New(debug.ID, func(into any) error {
			return yaml.Unmarshal([]byte("i_know_this_is_for_testing: true"), into)
		})
		if err != nil {
			t.Fatal(err)
		}
		e, err := pipeline.New(config.Policy{Thresholds: config.Thresholds{Tag: 5, Quarantine: 10, Reject: 20}}, []pipeline.Plugin{
			{Config: config.Plugin{Name: "debug", Type: "builtin", Phase: "cheap", Timeout: time.Second, OnError: config.OnErrorIgnore, AllowBlocking: true}, Plugin: dbg},
			{Config: config.Plugin{Name: "failing", Type: "builtin", Phase: "network", Timeout: time.Second, OnError: config.OnErrorTempFail}, Plugin: failing{}},
		}, quiet())
		if err != nil {
			t.Fatal(err)
		}
		proc = e
	}
	cfg := Config{Pipeline: proc, Recorder: h.rec, Quarantine: DirQuarantine{Dir: h.qdir}, Log: quiet()}
	if adjust != nil {
		adjust(&cfg)
	}
	h.srv = New(cfg)
	ln, err := Listen("tcp://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.addr = ln.Addr().String()
	go func() { h.errCh <- h.srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		h.srv.Shutdown(ctx)
	})
	return h
}

type mail struct {
	headers [][2]string
	body    string
	auth    string
	size    int
}

type outcome struct {
	act  *milter.Action
	mods []milter.ModifyAction
}

func (h *harness) send(t *testing.T, m mail) outcome {
	t.Helper()
	client := milter.NewClient("tcp", h.addr, milter.WithReadTimeout(30*time.Second))
	macros := milter.NewMacroBag()
	s, err := client.Session(macros)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	lead := ""
	if s.ProtocolOption(milter.OptHeaderLeadingSpace) {
		lead = " "
	}
	step := func(act *milter.Action, err error) bool {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return act.Type == milter.ActionContinue
	}
	step(s.Conn("mail.partner.test", milter.FamilyInet, 40000, "10.77.0.30"))
	macros.Set(milter.MacroTlsVersion, "TLSv1.3")
	macros.Set(milter.MacroCipher, "TLS_AES_256_GCM_SHA384")
	step(s.Helo("mail.partner.test"))
	macros.Set(milter.MacroAuthAuthen, m.auth)
	args := ""
	if m.size > 0 {
		args = fmt.Sprintf("SIZE=%d", m.size)
	}
	step(s.Mail("<carol@partner.test>", args))
	step(s.Rcpt("<alice@corp.test>", ""))
	step(s.Rcpt("<bob@corp.test>", ""))
	step(s.DataStart())
	for _, hd := range m.headers {
		step(s.HeaderField(hd[0], lead+hd[1], nil))
	}
	step(s.HeaderEnd())
	macros.Set(milter.MacroQueueId, "4QUEUE1")
	mods, act, err := s.BodyReadFrom(strings.NewReader(m.body))
	if err != nil {
		t.Fatal(err)
	}
	return outcome{act, mods}
}

func basic(extra ...[2]string) [][2]string {
	return append([][2]string{
		{"From", "Carol <carol@partner.test>"},
		{"To", "alice@corp.test"},
		{"Subject", "Hello there"},
	}, extra...)
}

func headerOps(mods []milter.ModifyAction) map[string][]milter.ModifyAction {
	out := map[string][]milter.ModifyAction{}
	for _, m := range mods {
		out[m.HeaderName] = append(out[m.HeaderName], m)
	}
	return out
}

func TestAcceptAddsHeadersAndRemovesForged(t *testing.T) {
	h := start(t, nil)
	o := h.send(t, mail{
		headers: basic([2]string{"X-Scalemail-Verdict", "accept"}, [2]string{"x-scalemail-score", "0"}, [2]string{"X-Scalemail-Verdict", "accept"}),
		body:    "hi\r\n",
	})
	if o.act.Type != milter.ActionAccept {
		t.Fatalf("action %s, want accept", o.act)
	}
	ops := headerOps(o.mods)
	res := h.rec.last(t)

	// Forged ones are deleted, highest index first, then ours added.
	var deleted []string
	for _, m := range o.mods {
		if m.Type == milter.ActionChangeHeader && m.HeaderValue == "" {
			deleted = append(deleted, fmt.Sprintf("%s/%d", m.HeaderName, m.HeaderIndex))
		}
	}
	if got := strings.Join(deleted, " "); got != "X-Scalemail-Score/1 X-Scalemail-Verdict/2 X-Scalemail-Verdict/1" {
		t.Errorf("deleted %q", got)
	}
	for name, want := range map[string]string{"X-Scalemail-ID": res.Message.ID, "X-Scalemail-Score": "0", "X-Scalemail-Verdict": "accept"} {
		var added []string
		for _, m := range ops[name] {
			if m.Type == milter.ActionAddHeader {
				added = append(added, strings.TrimSpace(m.HeaderValue))
			}
		}
		if len(added) != 1 || added[0] != want {
			t.Errorf("%s added %q, want %q", name, added, want)
		}
	}
	ar := ops["Authentication-Results"]
	if len(ar) != 1 || ar[0].Type != milter.ActionInsertHeader || ar[0].HeaderIndex != 0 {
		t.Errorf("header annotation: %+v", ar)
	}

	env := res.Message.Envelope
	want := core.Envelope{ClientIP: "10.77.0.30", ClientHostname: "mail.partner.test", Helo: "mail.partner.test",
		MailFrom: "carol@partner.test", RcptTo: []string{"alice@corp.test", "bob@corp.test"},
		TLS: true, TLSVersion: "TLSv1.3", TLSCipher: "TLS_AES_256_GCM_SHA384"}
	if fmt.Sprint(env) != fmt.Sprint(want) {
		t.Errorf("envelope\n got %+v\nwant %+v", env, want)
	}
	if res.Message.QueueID != "4QUEUE1" || res.Message.Direction != core.Inbound {
		t.Errorf("queue id %q, direction %s", res.Message.QueueID, res.Message.Direction)
	}
	if got := res.Message.Header().Get("Subject"); got != "Hello there" {
		t.Errorf("raw message not rebuilt: subject %q\n%s", got, res.Message.Raw)
	}
	if !bytes.HasSuffix(res.Message.Raw, []byte("\r\n\r\nhi\r\n")) {
		t.Errorf("raw message %q", res.Message.Raw)
	}
}

func TestDispositions(t *testing.T) {
	h := start(t, nil)
	tests := []struct {
		name    string
		extra   [][2]string
		auth    string
		want    milter.ActionType
		code    uint16
		replyRe string
		disp    core.Disposition
	}{
		{"tag", [][2]string{{"X-Lab-Score", "6"}}, "", milter.ActionAccept, 0, "", core.Tag},
		{"quarantine by score", [][2]string{{"X-Lab-Score", "12"}}, "", milter.ActionDiscard, 0, "", core.Quarantine},
		{"quarantine by action", [][2]string{{"X-Lab-Action", "quarantine"}}, "", milter.ActionDiscard, 0, "", core.Quarantine},
		{"reject", [][2]string{{"X-Lab-Score", "25"}}, "", milter.ActionRejectWithCode, 550, "550 5.7.1 Message rejected, reference ", core.Reject},
		{"reject by action", [][2]string{{"X-Lab-Action", "reject"}}, "", milter.ActionRejectWithCode, 550, "550 5.7.1 ", core.Reject},
		{"tempfail", [][2]string{{"X-Fail", "1"}}, "", milter.ActionRejectWithCode, 451, "451 4.7.1 ", core.TempFail},
		{"outbound", nil, "alice@corp.test", milter.ActionAccept, 0, "", core.Accept},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := h.send(t, mail{headers: basic(tt.extra...), body: "body\r\n", auth: tt.auth})
			res := h.rec.last(t)
			if o.act.Type != tt.want || (tt.code != 0 && (o.act.SMTPCode != tt.code || !strings.HasPrefix(o.act.SMTPReply, tt.replyRe))) {
				t.Errorf("action %s, want %d %d %q", o.act, tt.want, tt.code, tt.replyRe)
			}
			if res.Verdict.Disposition != tt.disp {
				t.Errorf("recorded %s, want %s", res.Verdict.Disposition, tt.disp)
			}
			if strings.Contains(o.act.SMTPReply, debug.RuleID) {
				t.Error("reply leaks the rule ID")
			}
			if tt.code == 550 && !strings.Contains(o.act.SMTPReply, res.Message.ID) {
				t.Error("reply lacks the message ID")
			}
			switch tt.disp {
			case core.Tag:
				subj := headerOps(o.mods)["Subject"]
				if len(subj) != 1 || subj[0].Type != milter.ActionChangeHeader || strings.TrimSpace(subj[0].HeaderValue) != "[SUSPICIOUS] Hello there" {
					t.Errorf("subject change %+v", subj)
				}
			case core.Quarantine:
				data, err := os.ReadFile(filepath.Join(h.qdir, res.Message.ID+".eml"))
				if err != nil || !bytes.Equal(data, res.Message.Raw) {
					t.Errorf("quarantined copy: %v", err)
				}
			case core.Accept:
				if res.Message.Direction != core.Outbound || res.Message.Envelope.AuthUser != "alice@corp.test" {
					t.Errorf("direction %s auth %q", res.Message.Direction, res.Message.Envelope.AuthUser)
				}
			}
		})
	}
}

type sizeProbe struct{ size int }

func (p *sizeProbe) Process(_ context.Context, m *core.Message) *core.Result {
	p.size = len(m.Raw)
	return &core.Result{Message: m, Verdict: core.Verdict{Disposition: core.Accept}}
}

// A 25 MB message must not be held in more than a few copies. TotalAlloc
// counts every byte allocated while it passes, garbage and the test client
// included, so it is an upper bound on what is held at once. Observed: about
// 2 copies with SIZE= (one buffer plus the protocol packets), about 4 without
// (the buffer grows by doubling).
func TestLargeMessageMemory(t *testing.T) {
	if raceEnabled {
		t.Skip("allocation counts are meaningless under the race detector")
	}
	probe := &sizeProbe{}
	h := start(t, probe)
	const size = 25 << 20
	line := strings.Repeat("A", 998) + "\r\n"
	body := strings.Repeat(line, size/len(line))

	for _, declared := range []int{len(body) + 200, 0} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		o := h.send(t, mail{headers: basic(), body: body, size: declared})
		runtime.ReadMemStats(&after)
		if o.act.Type != milter.ActionAccept || probe.size < size-len(line) {
			t.Fatalf("action %s, size seen %d", o.act, probe.size)
		}
		alloc := after.TotalAlloc - before.TotalAlloc
		t.Logf("SIZE=%d: %d MiB allocated for a %d MiB message", declared, alloc>>20, len(body)>>20)
		limit := 5 * uint64(len(body))
		if declared > 0 {
			limit = 3 * uint64(len(body))
		}
		if alloc > limit {
			t.Errorf("SIZE=%d: allocated %d MiB, limit %d MiB", declared, alloc>>20, limit>>20)
		}
	}
}

func TestTooBig(t *testing.T) {
	probe := &sizeProbe{}
	h := start(t, probe)
	h.srv.cfg.MaxMessageBytes = 1 << 20
	o := h.send(t, mail{headers: basic(), body: strings.Repeat("x\r\n", 1<<19)})
	if o.act.SMTPCode != 552 {
		t.Errorf("action %s, want 552", o.act)
	}
}

type slowProc struct{ started chan struct{} }

func (p slowProc) Process(_ context.Context, m *core.Message) *core.Result {
	close(p.started)
	time.Sleep(300 * time.Millisecond)
	return &core.Result{Message: m, Verdict: core.Verdict{Disposition: core.Accept}}
}

// A message whose pipeline is running when shutdown starts still gets its
// answer.
func TestShutdownFinishesMessages(t *testing.T) {
	p := slowProc{started: make(chan struct{})}
	h := start(t, p)
	done := make(chan outcome, 1)
	go func() { done <- h.send(t, mail{headers: basic(), body: "x\r\n"}) }()
	<-p.started
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.srv.Shutdown(ctx); err != nil {
		t.Errorf("shutdown: %v", err)
	}
	select {
	case o := <-done:
		if o.act.Type != milter.ActionAccept {
			t.Errorf("action %s", o.act)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("message not answered")
	}
	if err := <-h.errCh; err != nil {
		t.Errorf("serve: %v", err)
	}
}
