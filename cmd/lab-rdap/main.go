// Command lab-rdap is a stand-in RDAP server for the lab's .test zones,
// for the domain-age plugin. LAB ONLY: it answers from a fixed table and
// computes the registration dates at request time, so that the attacker's
// domains always look a few days old.
//
//	GET /domain/<name>  RFC 9083 domain object, or 404
//	GET /help           a short RFC 9083 help object (health check)
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// ages is how long ago each lab domain was registered.
var ages = map[string]time.Duration{
	"evil.test":    3 * 24 * time.Hour, // the attacker's own domain
	"c0rp.test":    5 * 24 * time.Hour, // look-alike of corp.test
	"partner.test": 8 * 365 * 24 * time.Hour,
	"corp.test":    12 * 365 * 24 * time.Hour,
	// AiTM measurement (eval/results/aitm.md): one new, the rest aged, so
	// domain age is separable from the page check.
	"notify-send.test":   4 * 365 * 24 * time.Hour, // aged sender domain of the lures
	"mail-portal.test":   4 * 24 * time.Hour,       // newly registered lure host
	"secure-vault.test":  6 * 365 * 24 * time.Hour, // aged baseline + evasion variants
	"click-track.test":   5 * 365 * 24 * time.Hour, // aged redirector hop
	"corp-test-sso.test": 6 * 365 * 24 * time.Hour, // aged look-alike of login.corp.test
}

func main() {
	listen := flag.String("listen", ":8080", "listen address")
	health := flag.String("healthcheck", "", "GET this URL and exit 0 on 200 (for the container health check)")
	flag.Parse()
	// LAB_EVIL_AGE_DAYS makes the attacker's domain aged, to measure
	// detection without the help of the domain-age rule.
	if v := os.Getenv("LAB_EVIL_AGE_DAYS"); v != "" {
		d, err := strconv.Atoi(v)
		if err != nil || d < 0 {
			fmt.Fprintln(os.Stderr, "lab-rdap: LAB_EVIL_AGE_DAYS must be a number of days")
			os.Exit(2)
		}
		ages["evil.test"] = time.Duration(d) * 24 * time.Hour
	}
	if *health != "" {
		resp, err := http.Get(*health)
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	srv := &http.Server{
		Addr:              *listen,
		Handler:           handler(time.Now, log),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Info("lab-rdap started", "listen", *listen)
	if err := srv.ListenAndServe(); err != nil {
		log.Error("lab-rdap stopped", "error", err)
		os.Exit(1)
	}
}

func handler(now func() time.Time, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /help", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"rdapConformance": []string{"rdap_level_0"},
			"notices":         []map[string]any{{"title": "lab", "description": []string{"Scalemail lab RDAP server; answers for the lab's .test zones only."}}},
		})
	})
	mux.HandleFunc("GET /domain/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(strings.ToLower(r.PathValue("name")), ".")
		age, ok := ages[name]
		log.Info("query", "domain", name, "known", ok)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{
				"rdapConformance": []string{"rdap_level_0"}, "errorCode": 404, "title": "Not Found",
			})
			return
		}
		reg := now().Add(-age).UTC().Truncate(time.Second)
		writeJSON(w, http.StatusOK, map[string]any{
			"rdapConformance": []string{"rdap_level_0"},
			"objectClassName": "domain",
			"ldhName":         strings.ToUpper(name),
			"status":          []string{"active"},
			"events": []map[string]string{
				{"eventAction": "registration", "eventDate": reg.Format(time.RFC3339)},
				{"eventAction": "expiration", "eventDate": reg.AddDate(1, 0, 0).Format(time.RFC3339)},
			},
		})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/rdap+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
