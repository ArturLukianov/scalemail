package pluginrpc

import (
	"context"
	"fmt"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	pb "mailgate/gen/mailgate/plugin/v1"
	"mailgate/internal/core"
)

// MaxMessageBytes bounds one RPC in either direction. It has to hold a whole
// mail with attachments plus the artifacts taken out of it.
const MaxMessageBytes = 64 << 20

// Client is a remote plugin. It implements core.Plugin.
type Client struct {
	conn *grpc.ClientConn
	rpc  pb.PluginServiceClient
	info core.PluginInfo
}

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
	d, err := c.rpc.Process(ctx, messageToPB(m))
	if err != nil {
		return core.Delta{}, err
	}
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
