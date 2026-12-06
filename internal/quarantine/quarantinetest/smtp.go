// Package quarantinetest provides a fake SMTP server standing in for the
// Postfix re-injection listener in tests.
package quarantinetest

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
)

// Delivery is one message the server accepted.
type Delivery struct {
	From string
	To   []string
	Data []byte
}

type Server struct {
	Addr string

	mu         sync.Mutex
	deliveries []Delivery
	// RejectRcpt makes RCPT TO fail for this address.
	RejectRcpt string
	// Delay is waited in DATA, to widen race windows.
	Delay time.Duration
}

// Start runs the server on a loopback port until the test ends.
func Start(t testing.TB) *Server {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: l.Addr().String()}
	srv := smtp.NewServer(s)
	srv.Domain = "fake.test"
	srv.ReadTimeout = 10 * time.Second
	srv.WriteTimeout = 10 * time.Second
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return s
}

func (s *Server) Deliveries() []Delivery {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Delivery(nil), s.deliveries...)
}

func (s *Server) NewSession(*smtp.Conn) (smtp.Session, error) { return &session{srv: s}, nil }

type session struct {
	srv *Server
	d   Delivery
}

func (s *session) Reset()        { s.d = Delivery{} }
func (s *session) Logout() error { return nil }

func (s *session) Mail(from string, _ *smtp.MailOptions) error {
	s.d.From = from
	return nil
}

func (s *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.srv.mu.Lock()
	reject := s.srv.RejectRcpt
	s.srv.mu.Unlock()
	if to == reject {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "no such user"}
	}
	s.d.To = append(s.d.To, to)
	return nil
}

func (s *session) Data(r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if len(s.d.To) == 0 {
		return errors.New("no recipients")
	}
	s.srv.mu.Lock()
	delay := s.srv.Delay
	s.srv.mu.Unlock()
	time.Sleep(delay)
	s.d.Data = data
	s.srv.mu.Lock()
	s.srv.deliveries = append(s.srv.deliveries, s.d)
	s.srv.mu.Unlock()
	return nil
}
