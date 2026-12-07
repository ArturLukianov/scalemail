package main

import (
	"flag"
	"log/slog"
	"net/http"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

func main() {
	cfgPath := flag.String("config", "/etc/scalemail/lab-aitm.yaml", "configuration file")
	listen := flag.String("listen", ":80", "victim-facing listen address")
	admin := flag.String("admin", ":8081", "lab-only control listen address (arming)")
	health := flag.String("healthcheck", "", "GET this URL and exit 0 on 200 (container health check)")
	flag.Parse()

	if *health != "" {
		resp, err := http.Get(*health)
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	data, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Error("lab-aitm: read config", "error", err)
		os.Exit(1)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		log.Error("lab-aitm: parse config", "error", err)
		os.Exit(1)
	}
	// The default transport is fine: the upstream is the trusted lab login
	// host, resolved through the lab DNS. The proxy refuses any other
	// upstream by construction (director always rewrites to this one).
	srv, err := newServer(cfg, nil, log)
	if err != nil {
		log.Error("lab-aitm: build", "error", err)
		os.Exit(1)
	}

	go func() {
		a := &http.Server{Addr: *admin, Handler: srv.control(), ReadHeaderTimeout: 5 * time.Second}
		log.Info("lab-aitm: control endpoint (lab only)", "listen", *admin)
		if err := a.ListenAndServe(); err != nil {
			log.Error("lab-aitm: control stopped", "error", err)
		}
	}()

	s := &http.Server{Addr: *listen, Handler: srv.handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Info("lab-aitm started (inert AiTM stand-in)", "listen", *listen, "upstream", cfg.Upstream, "lures", len(cfg.Lures))
	if err := s.ListenAndServe(); err != nil {
		log.Error("lab-aitm stopped", "error", err)
		os.Exit(1)
	}
}
