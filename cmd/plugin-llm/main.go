// Command plugin-llm serves the LLM analyzer (internal/plugins/llm) as a
// remote gateway plugin over gRPC. It runs in its own container because it
// is slow, may cost money per call and holds the API key.
//
// Configuration: a YAML file (-config, or PLUGIN_LLM_CONFIG), see
// deploy/plugin-llm/config.example.yaml. The environment supplies the API
// keys (each backend names its variable), PLUGIN_LLM_LISTEN overrides the
// listen address and PLUGIN_LLM_ORDER the backend order.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"scalemail/internal/pluginrpc"
	"scalemail/internal/plugins/llm"
)

func main() {
	configPath := flag.String("config", envOr("PLUGIN_LLM_CONFIG", "/etc/scalemail/plugin-llm.yaml"), "path to the configuration file")
	listen := flag.String("listen", envOr("PLUGIN_LLM_LISTEN", "0.0.0.0:9000"), "gRPC listen address")
	health := flag.Bool("healthcheck", false, "ask the plugin at -listen to describe itself and exit 0 if it answers (for the container health check)")
	flag.Parse()

	if *health {
		if err := healthcheck(*listen); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)
	if err := run(*configPath, *listen, log); err != nil {
		log.Error("plugin-llm stopped", "error", err)
		os.Exit(1)
	}
}

func run(configPath, listen string, log *slog.Logger) error {
	cfg, err := llm.LoadConfig(configPath)
	if err != nil {
		return err
	}
	p, err := llm.New(cfg, log)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("plugin-llm started", "listen", l.Addr().String(), "backends", p.BackendNames(), "version", llm.Version)
	return pluginrpc.Serve(ctx, l, p)
}

func healthcheck(listen string) error {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := pluginrpc.Dial(ctx, net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return err
	}
	return c.Close()
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
