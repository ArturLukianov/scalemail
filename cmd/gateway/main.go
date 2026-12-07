// Command gateway is the mail filtering gateway. Postfix hands it every
// message over the milter protocol; it runs the plugin pipeline, scores the
// message and tells Postfix what to do with it.
//
// "gateway -config FILE user ..." manages the users of the web console
// (see userUsage).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"scalemail/internal/api"
	"scalemail/internal/archive"
	"scalemail/internal/blocklist"
	"scalemail/internal/config"
	"scalemail/internal/core"
	"scalemail/internal/feeds"
	"scalemail/internal/milter"
	"scalemail/internal/orgctx"
	"scalemail/internal/pipeline"
	"scalemail/internal/pluginrpc"
	"scalemail/internal/plugins"
	"scalemail/internal/posture"
	"scalemail/internal/quarantine"
	"scalemail/internal/store"
	"scalemail/web"

	_ "scalemail/internal/plugins/auth"
	blocklistplugin "scalemail/internal/plugins/blocklist"
	_ "scalemail/internal/plugins/debug"
	"scalemail/internal/plugins/dkimsign"
	_ "scalemail/internal/plugins/domainage" // domain-age
	_ "scalemail/internal/plugins/extract"   // extract-mime, extract-urls, extract-qr
	_ "scalemail/internal/plugins/heuristics"
	_ "scalemail/internal/plugins/ioc"
	_ "scalemail/internal/plugins/normalize" // normalize-idn
	reportsplugin "scalemail/internal/plugins/reports"
	_ "scalemail/internal/plugins/trust"
)

// shutdownGrace is how long messages in progress get to finish. It is above
// the milter's per-message timeout and below stop_grace_period in compose.yaml.
const shutdownGrace = 55 * time.Second

func main() {
	configPath := flag.String("config", "/etc/scalemail/config.yaml", "path to the configuration file")
	check := flag.Bool("check", false, "check the configuration and exit")
	health := flag.Bool("healthcheck", false, "ask the running gateway's /api/health on listen.http and exit 0 if it answers (container health check)")
	flag.IntVar(&seedN, "seed", 0, "record N made-up messages in the database and exit (front-end work)")
	flag.IntVar(&retentionDays, "retention-days", 30, "delete held mail and records older than this many days; 0 keeps them")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: gateway [flags]\n       gateway [-config FILE] user COMMAND ... (gateway user help)\n\nflags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() > 0 {
		if flag.Arg(0) != "user" {
			flag.Usage()
			os.Exit(2)
		}
		if err := runUser(*configPath, flag.Args()[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "gateway:", err)
			os.Exit(1)
		}
		return
	}

	if *health {
		if err := healthcheck(*configPath); err != nil {
			fmt.Fprintln(os.Stderr, "gateway: unhealthy:", err)
			os.Exit(1)
		}
		return
	}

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
	quar, err := quarantine.New(quarantine.Options{Dir: cfg.Quarantine.Dir, Reinject: cfg.Quarantine.Reinject, Store: db, Logger: log,
		LocalDomains: cfg.Policy.LocalDomains})
	if err != nil {
		return err
	}
	if seedN > 0 {
		return store.Seed(ctx, db, quar, seedN, uint64(time.Now().UnixNano()))
	}

	orgSvc, err := orgctx.NewService(ctx, cfg.Context, cfg.Policy.LocalDomains, db, log)
	if err != nil {
		return err
	}

	blSvc, err := blocklist.NewService(ctx, db, blocklistEntries(cfg), orgSvc.Current, log)
	if err != nil {
		return err
	}

	loaded, err := loadPlugins(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer closePlugins(loaded, log)
	for _, p := range loaded {
		if bp, ok := p.Plugin.(*blocklistplugin.Plugin); ok {
			bp.SetSource(blSvc)
		}
	}
	postureSvc, err := newPosture(cfg, orgSvc, db, log)
	if err != nil {
		return err
	}
	for _, p := range loaded {
		if rp, ok := p.Plugin.(*reportsplugin.Plugin); ok && postureSvc != nil {
			rp.SetSink(postureSvc)
		}
	}
	if postureSvc != nil {
		go postureSvc.Run(ctx)
	}
	// Reload for changes made by another instance; hits are written in
	// batches, so a crash loses at most the last interval's counts.
	go blSvc.Run(ctx, 30*time.Second, 10*time.Second)
	engine, err := pipeline.New(cfg.Policy, loaded, log)
	if err != nil {
		return err
	}
	engine.SetOrgSource(orgSvc.Current)

	var arch *archive.Archive
	if cfg.Archive.Dir != "" {
		arch, err = archive.New(archive.Options{Dir: cfg.Archive.Dir, MaxBytesTotal: cfg.Archive.MaxBytesTotal, MaxAge: cfg.Archive.MaxAge, Logger: log})
		if err != nil {
			return err
		}
	}
	if cfg.Policy.Monitor() {
		log.Warn("policy.mode is monitor: verdicts are recorded but every message is delivered")
	}

	ln, err := milter.Listen(cfg.Listen.Milter)
	if err != nil {
		return err
	}
	mcfg := milter.Config{
		Pipeline:     engine,
		Recorder:     db,
		Quarantine:   quar,
		HeaderPrefix: cfg.Policy.HeaderPrefix,
		Log:          log,
		Monitor:      cfg.Policy.Monitor(),
	}
	if arch != nil {
		mcfg.Archive = arch
	}
	mf := milter.New(mcfg)
	serveErr := make(chan error, 1)
	go func() { serveErr <- mf.Serve(ln) }()

	authSvc, err := newAuth(cfg, db, log)
	if err != nil {
		return err
	}
	if authSvc.Enabled() {
		if n, err := db.CountUsers(ctx); err == nil && n == 0 {
			log.Warn("auth.mode is local but there are no users; create an administrator with: gateway -config " + configPath + " user add NAME --role admin")
		}
		if !cfg.Auth.CookieSecure {
			log.Warn("auth.cookie_secure is false: the session cookie is sent over plain HTTP unless the gateway itself serves TLS; set it to true behind a TLS-terminating proxy")
		}
		go authSvc.RunCleanup(ctx, 10*time.Minute)
	} else if !config.IsLoopback(cfg.Listen.HTTP) {
		log.Warn("auth.mode is none on a listener that is not loopback (allow_insecure_no_auth): anyone who can reach " + cfg.Listen.HTTP + " is an administrator")
	}

	go runRetention(ctx, quar, arch, time.Duration(retentionDays)*24*time.Hour, 6*time.Hour, log)
	var postureAPI api.PostureService
	if postureSvc != nil {
		postureAPI = postureSvc
	}
	var archAPI api.Archive
	if arch != nil {
		archAPI = arch
	}
	httpSrv := api.NewServer(cfg.Listen.HTTP, api.New(api.Options{
		Posture: postureAPI, Archive: archAPI,
		Store: db, Quarantine: quar, Config: cfg, Plugins: pluginInfos(loaded), Feeds: feedStatus(loaded), Context: orgSvc, Blocklist: blSvc, Logger: log,
		UI:   webUI(log),
		Auth: authSvc, CookieSecure: cfg.Auth.CookieSecure, TrustedProxies: cfg.Auth.ProxyPrefixes(),
		AllowedHosts: cfg.Listen.AllowedHosts,
	}), log)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server", "error", err)
			stop()
		}
	}()
	log.Info("gateway started", "milter", cfg.Listen.Milter, "http", cfg.Listen.HTTP, "auth", cfg.Auth.Mode, "plugins", len(loaded))

	select {
	case <-ctx.Done():
	case err := <-serveErr:
		return fmt.Errorf("milter: %w", err)
	}
	log.Info("gateway stopping")
	// Mail first: messages in progress must finish and be recorded before
	// the API and the database go away.
	sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := mf.Shutdown(sctx); err != nil {
		log.Warn("milter shutdown", "error", err)
	}
	if err := blSvc.Flush(sctx); err != nil {
		log.Warn("blocklist hits not written", "error", err)
	}
	hctx, hcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer hcancel()
	if err := httpSrv.Shutdown(hctx); err != nil {
		log.Warn("http shutdown", "error", err)
	}
	log.Info("gateway stopped")
	return nil
}

var seedN, retentionDays int

// healthcheck asks the gateway's own HTTP listener, by loopback, whether it
// is up: the distroless image has no curl for the container health check.
func healthcheck(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(cfg.Listen.HTTP)
	if err != nil {
		return err
	}
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/api/health")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// runRetention purges old records and held mail (when retention is
// positive) and prunes the archive by its own bounds, once at start and
// then every interval.
func runRetention(ctx context.Context, quar *quarantine.Q, arch *archive.Archive, retention, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if retention > 0 {
			if err := quar.Purge(ctx, retention); err != nil && ctx.Err() == nil {
				log.Error("retention", "error", err)
			}
		}
		if arch != nil {
			if err := arch.Prune(ctx); err != nil && ctx.Err() == nil {
				log.Error("archive retention", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// newPosture builds the domain posture service, or nil when it is off.
func newPosture(cfg *config.Config, orgSvc *orgctx.Service, db *store.DB, log *slog.Logger) (*posture.Service, error) {
	if !cfg.Posture.IsEnabled(cfg.Policy.LocalDomains) {
		if len(cfg.Posture.Reports.Addresses) > 0 {
			log.Warn("posture is off: reports sent to posture.reports.addresses are not stored")
		}
		return nil, nil
	}
	return posture.New(posture.Options{
		Settings:     cfg.Posture,
		LocalDomains: cfg.Policy.LocalDomains,
		Domains:      func() []string { return orgSvc.Current().Domains },
		Store:        db,
		DKIM:         dkimKeys(cfg, log),
		Logger:       log,
	})
}

// dkimKeys are the public halves of the dkim-sign plugin's keys, for the
// posture check that the published key matches. The private key stays
// here; a key that cannot be read is reported by the check, not logged.
func dkimKeys(cfg *config.Config, log *slog.Logger) []posture.DKIMKey {
	var out []posture.DKIMKey
	for _, pc := range cfg.Plugins {
		if pc.Type != "builtin" || pc.Builtin != "dkim-sign" || !pc.IsEnabled() {
			continue
		}
		var st dkimsign.Settings
		if err := pc.DecodeSettings(&st); err != nil || st.Domain == "" || st.Selector == "" {
			continue
		}
		k := posture.DKIMKey{Domain: strings.ToLower(strings.TrimSuffix(st.Domain, ".")), Selector: st.Selector}
		if signer, err := dkimsign.LoadKey(st.KeyFile); err != nil {
			k.LoadErr = "the key file could not be read"
			log.Warn("posture: DKIM key not readable for the match check", "plugin", pc.Name)
		} else {
			k.Public = signer.Public()
		}
		out = append(out, k)
	}
	return out
}

// blocklistEntries are the configuration file's blocklist entries, parsed
// by config.Parse.
func blocklistEntries(cfg *config.Config) []blocklist.Entry {
	out := make([]blocklist.Entry, 0, len(cfg.Blocklist))
	for _, e := range cfg.Blocklist {
		out = append(out, blocklist.Entry{Kind: e.Kind, Value: e.Value, Action: e.Action, Note: e.Note, ExpiresAt: e.Expires})
	}
	return out
}

// webUI is the console built into the binary from web/dist, or nil (the
// API's placeholder page) for a binary built without `pnpm build`.
func webUI(log *slog.Logger) fs.FS {
	if !web.HasUI() {
		log.Warn("web console not built into this binary; serving the placeholder page (run pnpm build in web/)")
		return nil
	}
	return web.Dist()
}

// pluginInfos gives the API what each loaded plugin says about itself, by
// configured name.
func pluginInfos(loaded []pipeline.Plugin) api.StaticPlugins {
	out := api.StaticPlugins{}
	for _, p := range loaded {
		out[p.Config.Name] = p.Plugin.Info()
	}
	return out
}

// feedStatus shows the API the indicator feeds of every plugin that has some.
type feedStatus []pipeline.Plugin

func (fs feedStatus) FeedStatus(context.Context) []api.FeedStatus {
	var out []api.FeedStatus
	for _, p := range fs {
		sp, ok := p.Plugin.(feeds.StateProvider)
		if !ok {
			continue
		}
		for _, st := range sp.FeedStates() {
			out = append(out, api.FeedStatus{
				Name: st.Name, URL: st.URL, Indicators: st.Indicators,
				LastSuccess: st.LastSuccess, LastError: st.LastError, Matches: int(st.Matches),
			})
		}
	}
	return out
}

// closePlugins stops plugins that hold connections or background work.
func closePlugins(loaded []pipeline.Plugin, log *slog.Logger) {
	for _, p := range loaded {
		if c, ok := p.Plugin.(io.Closer); ok {
			if err := c.Close(); err != nil {
				log.Warn("plugin close", "name", p.Config.Name, "error", err)
			}
		}
	}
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
