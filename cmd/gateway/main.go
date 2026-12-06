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
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mailgate/internal/api"
	"mailgate/internal/config"
	"mailgate/internal/core"
	"mailgate/internal/pluginrpc"
	"mailgate/internal/plugins"
	"mailgate/internal/quarantine"
	"mailgate/internal/store"
)

func main() {
	configPath := flag.String("config", "/etc/mailgate/config.yaml", "path to the configuration file")
	check := flag.Bool("check", false, "check the configuration and exit")
	flag.IntVar(&seedN, "seed", 0, "record N made-up messages in the database and exit (front-end work)")
	flag.IntVar(&retentionDays, "retention-days", 30, "delete held mail and records older than this many days; 0 keeps them")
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

	db, err := store.Open(ctx, cfg.Database.Driver, cfg.Database.DSN, log)
	if err != nil {
		return err
	}
	defer db.Close()
	quar, err := quarantine.New(quarantine.Options{Dir: cfg.Quarantine.Dir, Reinject: cfg.Quarantine.Reinject, Store: db, Logger: log})
	if err != nil {
		return err
	}
	if seedN > 0 {
		return store.Seed(ctx, db, quar, seedN, uint64(time.Now().UnixNano()))
	}
	// For the pipeline (task 1): every result goes to recorder, quarantined
	// mail to holder.
	var (
		recorder core.Recorder        = db
		holder   core.QuarantineStore = quar
	)
	_, _ = recorder, holder

	loaded, err := loadPlugins(ctx, cfg, log)
	if err != nil {
		return err
	}
	go quar.RunRetention(ctx, time.Duration(retentionDays)*24*time.Hour, 6*time.Hour)
	httpSrv := api.NewServer(cfg.Listen.HTTP, api.New(api.Options{
		Store: db, Quarantine: quar, Config: cfg, Plugins: pluginInfos(cfg, loaded), Logger: log,
	}), log)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server", "error", err)
			stop()
		}
	}()
	log.Info("gateway started", "milter", cfg.Listen.Milter, "http", cfg.Listen.HTTP, "plugins", len(loaded))

	<-ctx.Done()
	log.Info("gateway stopping")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return httpSrv.Shutdown(shutCtx)
}

var seedN, retentionDays int

// pluginInfos pairs the loaded plugins with their configured names; loaded
// holds the enabled entries in configuration order.
func pluginInfos(cfg *config.Config, loaded []core.Plugin) api.StaticPlugins {
	out := api.StaticPlugins{}
	i := 0
	for _, pc := range cfg.Plugins {
		if pc.IsEnabled() && i < len(loaded) {
			out[pc.Name] = loaded[i].Info()
			i++
		}
	}
	return out
}

func loadPlugins(ctx context.Context, cfg *config.Config, log *slog.Logger) ([]core.Plugin, error) {
	var loaded []core.Plugin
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
		loaded = append(loaded, p)
	}
	return loaded, nil
}
