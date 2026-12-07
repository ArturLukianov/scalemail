// Package milter is the gateway's front end: Postfix hands every message to
// it over the milter protocol, it runs the pipeline and turns the verdict
// into an SMTP answer as the table in docs/architecture.md says.
//
// It uses the low-level server of github.com/d--j/go-milter rather than its
// mailfilter wrapper: we need the message as one []byte for core.Message,
// and collecting the chunks ourselves into a buffer sized from the SMTP SIZE
// parameter keeps that to a single copy of the message.
package milter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/d--j/go-milter"

	"scalemail/internal/core"
)

// Processor runs the pipeline. *pipeline.Engine implements it.
type Processor interface {
	Process(ctx context.Context, m *core.Message) *core.Result
}

type Config struct {
	Pipeline   Processor
	Recorder   core.Recorder
	Quarantine core.QuarantineStore
	// HeaderPrefix names the headers we add, e.g. "X-Scalemail".
	HeaderPrefix string
	// MaxMessageBytes bounds the buffered message. Postfix enforces its own
	// message_size_limit first; this is the gateway's own guard.
	MaxMessageBytes int
	// MessageTimeout bounds the whole pipeline for one message. It must stay
	// below Postfix's milter_content_timeout, or Postfix gives up first.
	MessageTimeout time.Duration
	Log            *slog.Logger
	// Monitor is policy.mode monitor: every verdict is recorded as it is,
	// and every message is delivered (see act).
	Monitor bool
	// Archive, when set, keeps the raw bytes of every message.
	Archive Archiver
}

// Archiver stores a processed message and returns where; *archive.Archive.
type Archiver interface {
	Store(r *core.Result) (string, error)
}

const (
	DefaultMaxMessageBytes = 40 << 20
	DefaultMessageTimeout  = 50 * time.Second
	maxRecipients          = 1000
	maxTrackedHeaders      = 1000
)

type Server struct {
	cfg Config
	srv *milter.Server

	mu       sync.Mutex
	inFlight int           // transactions between MAIL FROM and their end
	idle     chan struct{} // closed and replaced whenever inFlight drops to 0
	closing  bool
}

func New(cfg Config) *Server {
	if cfg.HeaderPrefix == "" {
		cfg.HeaderPrefix = "X-Scalemail"
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = DefaultMaxMessageBytes
	}
	if cfg.MessageTimeout <= 0 {
		cfg.MessageTimeout = DefaultMessageTimeout
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	s := &Server{cfg: cfg, idle: make(chan struct{})}
	s.srv = milter.NewServer(
		milter.WithDynamicMilter(func(_ uint32, _ milter.OptAction, proto milter.OptProtocol, _ milter.DataSize) milter.Milter {
			return &session{s: s, leadingSpace: proto&milter.OptHeaderLeadingSpace != 0}
		}),
		milter.WithActions(milter.OptAddHeader|milter.OptChangeHeader),
		milter.WithProtocol(milter.OptNoUnknown|milter.OptNoData),
		milter.WithOptionalProtocol(milter.OptHeaderLeadingSpace),
		// Ask for exactly the macros we use, whatever Postfix's defaults are.
		milter.WithMacroRequest(milter.StageConnect, []milter.MacroName{milter.MacroClientAddr, milter.MacroClientName}),
		milter.WithMacroRequest(milter.StageHelo, []milter.MacroName{milter.MacroTlsVersion, milter.MacroCipher}),
		milter.WithMacroRequest(milter.StageMail, []milter.MacroName{milter.MacroAuthAuthen, milter.MacroQueueId}),
		milter.WithMacroRequest(milter.StageEOM, []milter.MacroName{milter.MacroQueueId}),
		milter.WithOnPanic(func(v any) { cfg.Log.Error("milter panic", "panic", v) }),
	)
	return s
}

// Listen opens the listener for an address from listen.milter:
// "tcp://host:port", "unix:///path" or a bare "host:port".
func Listen(addr string) (net.Listener, error) {
	network, address := "tcp", addr
	if n, a, ok := strings.Cut(addr, "://"); ok {
		network, address = n, a
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
	case "unix":
		// A stale socket from a previous run would make Listen fail.
		if err := os.Remove(address); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("milter: %w", err)
		}
	default:
		return nil, fmt.Errorf("milter: unsupported address %q", addr)
	}
	ln, err := net.Listen(network, address)
	if err != nil {
		return nil, fmt.Errorf("milter: %w", err)
	}
	return ln, nil
}

// Serve blocks until Shutdown. It returns nil after a shutdown.
func (s *Server) Serve(ln net.Listener) error {
	err := s.srv.Serve(ln)
	s.mu.Lock()
	closing := s.closing
	s.mu.Unlock()
	if closing {
		return nil
	}
	return err
}

// Shutdown stops accepting connections and new transactions, waits until the
// messages in progress are answered (or ctx ends), then closes the remaining
// connections. Postfix keeps milter connections open while the SMTP client is
// connected, so idle connections are closed rather than waited for; Postfix
// then answers further mail on them with a temporary failure.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()

	sctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.srv.Shutdown(sctx) }()

	var err error
wait:
	for {
		s.mu.Lock()
		n, idle := s.inFlight, s.idle
		s.mu.Unlock()
		if n == 0 {
			break
		}
		s.cfg.Log.Info("waiting for messages in progress", "count", n)
		select {
		case <-idle:
		case err = <-done:
			// Every connection is gone already.
			cancel()
			return err
		case <-ctx.Done():
			err = ctx.Err()
			break wait
		}
	}
	cancel()
	if serr := <-done; err == nil && !errors.Is(serr, context.Canceled) {
		err = serr
	}
	return err
}

// begin registers a new transaction; false while shutting down.
func (s *Server) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.inFlight++
	return true
}

func (s *Server) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inFlight--
	if s.inFlight == 0 {
		close(s.idle)
		s.idle = make(chan struct{})
	}
}
