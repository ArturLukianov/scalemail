// Command gateway is the mail filtering gateway. Postfix hands it every
// message over the milter protocol; it runs the plugin pipeline, scores the
// message and tells Postfix what to do with it.
//
// This is the skeleton: it loads and checks the configuration and builds the
// plugins. The milter front end, the pipeline, the store and the web UI are
// added by the work packages in docs/tasks.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mailgate/internal/config"
	"mailgate/internal/core"
	"mailgate/internal/milter"
	"mailgate/internal/pipeline"
	"mailgate/internal/pluginrpc"
	"mailgate/internal/plugins"

	_ "mailgate/internal/plugins/debug"
)

// shutdownGrace is how long messages in progress get to finish. It is above
// the milter's per-message timeout and below stop_grace_period in compose.yaml.
const shutdownGrace = 55 * time.Second

func main() {
	configPath := flag.String("config", "/etc/mailgate/config.yaml", "path to the configuration file")
	check := flag.Bool("check", false, "check the configuration and exit")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)

	if err := run(*configPath, *check, log); err != nil {
		log.Error("gateway stopped", "error", err)
		os.Exit(1)
	}
}

func run(configPath string, check bool, log *slog.Logger) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if check {
		fmt.Printf("%s: ok, %d plugins\n", configPath, len(cfg.Plugins))
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	loaded, err := loadPlugins(ctx, cfg, log)
	if err != nil {
		return err
	}
	engine, err := pipeline.New(cfg.Policy, loaded, log)
	if err != nil {
		return err
	}

	ln, err := milter.Listen(cfg.Listen.Milter)
	if err != nil {
		return err
	}
	mf := milter.New(milter.Config{
		Pipeline:     engine,
		Recorder:     milter.LogRecorder{Log: log},
		Quarantine:   milter.DirQuarantine{Dir: cfg.Quarantine.Dir},
		HeaderPrefix: cfg.Policy.HeaderPrefix,
		Log:          log,
	})
	serveErr := make(chan error, 1)
	go func() { serveErr <- mf.Serve(ln) }()
	log.Info("gateway started", "milter", cfg.Listen.Milter, "http", cfg.Listen.HTTP, "plugins", len(loaded))

	select {
	case <-ctx.Done():
	case err := <-serveErr:
		return fmt.Errorf("milter: %w", err)
	}
	log.Info("gateway stopping")
	sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := mf.Shutdown(sctx); err != nil {
		log.Warn("milter shutdown", "error", err)
	}
	log.Info("gateway stopped")
	return nil
}

func loadPlugins(ctx context.Context, cfg *config.Config, log *slog.Logger) ([]pipeline.Plugin, error) {
	var loaded []pipeline.Plugin
	for _, pc := range cfg.Plugins {
		if !pc.IsEnabled() {
			continue
		}
		var (
			p   core.Plugin
			err error
		)
		switch pc.Type {
		case "builtin":
			p, err = plugins.New(pc.Builtin, pc.DecodeSettings)
		case "grpc":
			dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			p, err = pluginrpc.Dial(dialCtx, pc.Address)
			cancel()
		}
		if err != nil {
			return nil, fmt.Errorf("plugin %s: %w", pc.Name, err)
		}
		log.Info("plugin loaded", "name", pc.Name, "type", pc.Type, "phase", pc.Phase, "version", p.Info().Version)
		loaded = append(loaded, pipeline.Plugin{Config: pc, Plugin: p})
	}
	return loaded, nil
}
