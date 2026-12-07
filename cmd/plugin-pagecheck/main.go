// Command plugin-pagecheck serves the page checker (internal/plugins/pagecheck)
// as a remote gateway plugin over gRPC. It runs in its own container because
// it is the one component that connects to servers chosen by attackers.
//
// Configuration: a YAML file (-config, or PLUGIN_PAGECHECK_CONFIG), see
// deploy/plugin-pagecheck/config.example.yaml. PLUGIN_PAGECHECK_LISTEN
// overrides the listen address.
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
	"scalemail/internal/plugins/pagecheck"
)

func main() {
	configPath := flag.String("config", envOr("PLUGIN_PAGECHECK_CONFIG", "/etc/scalemail/plugin-pagecheck.yaml"), "path to the configuration file")
	listen := flag.String("listen", envOr("PLUGIN_PAGECHECK_LISTEN", "0.0.0.0:9000"), "gRPC listen address")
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
		log.Error("plugin-pagecheck stopped", "error", err)
		os.Exit(1)
	}
}

func run(configPath, listen string, log *slog.Logger) error {
	cfg, err := pagecheck.LoadConfig(configPath)
	if err != nil {
		return err
	}
	p, err := pagecheck.New(cfg, nil, log)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("plugin-pagecheck started", "listen", l.Addr().String(), "version", pagecheck.Version,
		"max_urls", cfg.MaxURLs, "fetch_scripts", cfg.FetchScripts, "llm", cfg.LLM.Enabled)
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
