package pluginrpc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	pb "scalemail/gen/scalemail/plugin/v1"
	"scalemail/internal/core"
)

// MaxMessageBytes bounds one RPC in either direction. It has to hold a whole
// mail with attachments plus the artifacts taken out of it.
const MaxMessageBytes = 64 << 20

// Client is a remote plugin. It implements core.Plugin.
type Client struct {
	conn *grpc.ClientConn
	rpc  pb.PluginServiceClient
	info core.PluginInfo
	// down is set when a call found the plugin unreachable. While it is set
	// and the connection is not back, calls fail at once instead of each
	// message waiting out its timeout.
	down atomic.Bool
}

// ErrUnavailable is returned without calling a plugin that is known to be
// unreachable.
var ErrUnavailable = errors.New("pluginrpc: plugin is unreachable")

// Dial connects to a remote plugin and asks it to describe itself, so a
// plugin that is down is reported at start-up and not on the first mail.
// Plugins live on an internal network, so the connection is not encrypted.
func Dial(ctx context.Context, address string, opts ...grpc.DialOption) (*Client, error) {
	opts = append([]grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(MaxMessageBytes),
			grpc.MaxCallSendMsgSize(MaxMessageBytes),
		),
		// Retry a lost plugin every few seconds at most; the default backs
		// off to two minutes, which is a long time to filter without it.
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff:           backoff.Config{BaseDelay: 500 * time.Millisecond, Multiplier: 1.6, Jitter: 0.2, MaxDelay: 5 * time.Second},
			MinConnectTimeout: 3 * time.Second,
		}),
	}, opts...)
	conn, err := grpc.NewClient(address, opts...)
	if err != nil {
		return nil, fmt.Errorf("pluginrpc: %s: %w", address, err)
	}
	c := &Client{conn: conn, rpc: pb.NewPluginServiceClient(conn)}
	if err := c.Refresh(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

// Refresh asks the plugin to describe itself again. It doubles as a health
// check.
func (c *Client) Refresh(ctx context.Context) error {
	info, err := c.rpc.Describe(ctx, &pb.DescribeRequest{})
	if err != nil {
		return fmt.Errorf("pluginrpc: describe %s: %w", c.conn.Target(), err)
	}
	c.info = infoFromPB(info)
	return nil
}

func (c *Client) Info() core.PluginInfo { return c.info }

func (c *Client) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	if c.down.Load() && c.conn.GetState() != connectivity.Ready {
		c.conn.Connect() // wakes an idle connection; otherwise gRPC is already retrying
		return core.Delta{}, ErrUnavailable
	}
	d, err := c.rpc.Process(ctx, messageToPB(m))
	if err != nil {
		// A deadline with a healthy connection is a slow plugin, not a lost one.
		if code := status.Code(err); code == codes.Unavailable ||
			(code == codes.DeadlineExceeded && c.conn.GetState() != connectivity.Ready) {
			c.down.Store(true)
		}
		return core.Delta{}, err
	}
	c.down.Store(false)
	return deltaFromPB(d), nil
}

func (c *Client) Close() error { return c.conn.Close() }

type server struct {
	pb.UnimplementedPluginServiceServer
	plugin core.Plugin
}

func (s *server) Describe(context.Context, *pb.DescribeRequest) (*pb.PluginInfo, error) {
	return infoToPB(s.plugin.Info()), nil
}

func (s *server) Process(ctx context.Context, m *pb.MessageContext) (*pb.Delta, error) {
	d, err := s.plugin.Process(ctx, messageFromPB(m))
	if err != nil {
		return nil, err
	}
	return deltaToPB(d), nil
}

// NewServer returns a gRPC server that exposes p.
func NewServer(p core.Plugin, opts ...grpc.ServerOption) *grpc.Server {
	opts = append([]grpc.ServerOption{
		grpc.MaxRecvMsgSize(MaxMessageBytes),
		grpc.MaxSendMsgSize(MaxMessageBytes),
	}, opts...)
	s := grpc.NewServer(opts...)
	pb.RegisterPluginServiceServer(s, &server{plugin: p})
	return s
}

// Serve exposes p on l until ctx is cancelled, then finishes the calls in
// progress and returns.
func Serve(ctx context.Context, l net.Listener, p core.Plugin) error {
	s := NewServer(p)
	stopped := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			s.GracefulStop()
		case <-stopped:
		}
	}()
	err := s.Serve(l)
	close(stopped)
	return err
}
