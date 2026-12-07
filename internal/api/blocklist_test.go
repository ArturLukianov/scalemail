package api

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"scalemail/internal/auth"
	"scalemail/internal/blocklist"
	"scalemail/internal/core"
	"scalemail/internal/store"
)

var blOrg = &core.OrgContext{
	Domains:  []string{"corp.test"},
	Partners: []core.OrgPartner{{Name: "Partner", Domains: []string{"partner.test"}}},
}

func newBlocklistEnv(t *testing.T) (*authEnv, map[auth.Role]string) {
	t.Helper()
	e := newAuthEnv(t, func(o *Options) {
		svc, err := blocklist.NewService(context.Background(), o.Store.(*store.DB),
			[]blocklist.Entry{{Kind: blocklist.KindDomain, Value: "static.test", Action: blocklist.ActionReject}},
			func() *core.OrgContext { return blOrg }, nil)
		if err != nil {
			t.Fatal(err)
		}
		o.Blocklist = svc
	})
	e.user("root", auth.RoleAdmin)
	e.user("op", auth.RoleOperator)
	e.user("obs", auth.RoleObserver)
	return e, map[auth.Role]string{
		auth.RoleAdmin:    e.login("root", testPassword),
		auth.RoleOperator: e.login("op", testPassword),
		auth.RoleObserver: e.login("obs", testPassword),
	}
}

type blList struct {
	Items      []blocklistView `json:"items"`
	Total      int64           `json:"total"`
	NextCursor string          `json:"next_cursor"`
}

func TestBlocklistAPI(t *testing.T) {
	e, c := newBlocklistEnv(t)
	op, obs, root := c[auth.RoleOperator], c[auth.RoleObserver], c[auth.RoleAdmin]

	rec := e.send(call{method: "POST", target: "/api/blocklist", cookie: op, body: `{"value":"Bad@Evil.test","note":"wave 1"}`})
	if rec.Code != 201 {
		t.Fatalf("add: %d %s", rec.Code, rec.Body)
	}
	added := decode[blocklistView](t, rec)
	if added.Value != "bad@evil.test" || added.Kind != "address" || added.Action != "reject" || added.CreatedBy != "op" || added.Source != "console" {
		t.Fatalf("added %+v", added)
	}

	rec = e.send(call{target: fmt.Sprintf("/api/blocklist/%d", added.ID), cookie: obs})
	if rec.Code != 200 || decode[blocklistView](t, rec).Value != "bad@evil.test" {
		t.Errorf("get: %d %s", rec.Code, rec.Body)
	}
	if rec := e.send(call{target: "/api/blocklist/999", cookie: obs}); rec.Code != 404 {
		t.Errorf("get missing: %d", rec.Code)
	}

	if rec := e.send(call{method: "POST", target: "/api/blocklist", cookie: obs, body: `{"value":"x.test"}`, noSpec: true}); rec.Code != 403 {
		t.Errorf("observer adds: %d", rec.Code)
	}

	rec = e.send(call{method: "POST", target: "/api/blocklist", cookie: op, body: `{"value":"bad@evil.test"}`})
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), fmt.Sprintf(`"entry_id":%d`, added.ID)) {
		t.Errorf("duplicate: %d %s", rec.Code, rec.Body)
	}
	if rec := e.send(call{method: "POST", target: "/api/blocklist", cookie: op, body: `{"value":"co.uk"}`}); rec.Code != 400 {
		t.Errorf("public suffix: %d %s", rec.Code, rec.Body)
	}
	rec = e.send(call{method: "POST", target: "/api/blocklist", cookie: root, body: `{"value":"corp.test","force":true}`})
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), `"needs_force":false`) {
		t.Errorf("own domain, forced: %d %s", rec.Code, rec.Body)
	}
	rec = e.send(call{method: "POST", target: "/api/blocklist", cookie: op, body: `{"value":"partner.test"}`})
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), `"needs_force":true`) {
		t.Errorf("partner domain: %d %s", rec.Code, rec.Body)
	}
	if rec := e.send(call{method: "POST", target: "/api/blocklist", cookie: op, body: `{"value":"partner.test","force":true}`}); rec.Code != 403 {
		t.Errorf("operator forces: %d %s", rec.Code, rec.Body)
	}
	if rec := e.send(call{method: "POST", target: "/api/blocklist", cookie: root, body: `{"value":"partner.test","force":true,"action":"quarantine"}`}); rec.Code != 201 {
		t.Errorf("admin forces: %d %s", rec.Code, rec.Body)
	}

	// Bulk.
	body, _ := json.Marshal(map[string]any{"text": "evil.test\nother@x.test, co.uk\n# c\nbad@evil.test", "action": "quarantine", "note": "bulk"})
	rec = e.send(call{method: "POST", target: "/api/blocklist/bulk", cookie: op, body: string(body)})
	if rec.Code != 200 {
		t.Fatalf("bulk: %d %s", rec.Code, rec.Body)
	}
	bulk := decode[struct {
		Added   []blocklistView  `json:"added"`
		Skipped []blocklist.Skip `json:"skipped"`
	}](t, rec)
	if len(bulk.Added) != 2 || len(bulk.Skipped) != 2 {
		t.Fatalf("bulk %+v", bulk)
	}

	// List, filters, paging.
	rec = e.send(call{target: "/api/blocklist", cookie: obs})
	l := decode[blList](t, rec)
	if rec.Code != 200 || l.Total != 5 || len(l.Items) != 5 {
		t.Fatalf("list: %d %+v", rec.Code, l)
	}
	l = decode[blList](t, e.send(call{target: "/api/blocklist?kind=domain&action=quarantine", cookie: obs}))
	if l.Total != 2 {
		t.Errorf("filtered: %+v", l)
	}
	l = decode[blList](t, e.send(call{target: "/api/blocklist?q=EVIL&limit=1", cookie: obs}))
	if l.Total != 2 || len(l.Items) != 1 || l.NextCursor == "" {
		t.Errorf("search page 1: %+v", l)
	}
	if rec := e.send(call{target: "/api/blocklist?kind=ip", cookie: obs, noSpec: true}); rec.Code != 400 {
		t.Errorf("bad kind: %d", rec.Code)
	}

	// Lookup.
	rec = e.send(call{target: "/api/blocklist/lookup?value=x%40mail.evil.test&value=good.test", cookie: obs})
	lk := decode[struct {
		Items []struct {
			Value   string          `json:"value"`
			Entries []blocklistView `json:"entries"`
		} `json:"items"`
	}](t, rec)
	if rec.Code != 200 || len(lk.Items) != 2 || len(lk.Items[0].Entries) != 1 || lk.Items[0].Entries[0].Value != "evil.test" || len(lk.Items[1].Entries) != 0 {
		t.Fatalf("lookup: %d %s", rec.Code, rec.Body)
	}

	// Edit.
	exp := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	rec = e.send(call{method: "PATCH", target: fmt.Sprintf("/api/blocklist/%d", added.ID), cookie: op, body: `{"action":"quarantine","expires_at":"` + exp + `"}`})
	if rec.Code != 200 {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body)
	}
	if v := decode[blocklistView](t, rec); v.Action != "quarantine" || v.ExpiresAt == nil || v.Note != "wave 1" {
		t.Fatalf("patched %+v", v)
	}
	rec = e.send(call{method: "PATCH", target: fmt.Sprintf("/api/blocklist/%d", added.ID), cookie: op, body: `{"expires_at":null}`})
	if v := decode[blocklistView](t, rec); rec.Code != 200 || v.ExpiresAt != nil {
		t.Fatalf("clear expiry: %d %s", rec.Code, rec.Body)
	}
	if rec := e.send(call{method: "PATCH", target: fmt.Sprintf("/api/blocklist/%d", added.ID), cookie: obs, body: `{"note":"x"}`, noSpec: true}); rec.Code != 403 {
		t.Errorf("observer edits: %d", rec.Code)
	}
	if rec := e.send(call{method: "PATCH", target: "/api/blocklist/999", cookie: op, body: `{"note":"x"}`}); rec.Code != 404 {
		t.Errorf("patch missing: %d", rec.Code)
	}
	static := decode[blList](t, e.send(call{target: "/api/blocklist?source=config", cookie: obs}))
	if len(static.Items) != 1 {
		t.Fatalf("config entries: %+v", static)
	}
	if rec := e.send(call{method: "DELETE", target: fmt.Sprintf("/api/blocklist/%d", static.Items[0].ID), cookie: op}); rec.Code != 409 {
		t.Errorf("delete config entry: %d", rec.Code)
	}

	// Delete.
	if rec := e.send(call{method: "DELETE", target: fmt.Sprintf("/api/blocklist/%d", added.ID), cookie: obs, noSpec: true}); rec.Code != 403 {
		t.Errorf("observer deletes: %d", rec.Code)
	}
	if rec := e.send(call{method: "DELETE", target: fmt.Sprintf("/api/blocklist/%d", added.ID), cookie: op}); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if rec := e.send(call{method: "DELETE", target: fmt.Sprintf("/api/blocklist/%d", added.ID), cookie: op}); rec.Code != 404 {
		t.Errorf("delete twice: %d", rec.Code)
	}

	// Audit: every change with its value.
	rec = e.send(call{target: "/api/audit?limit=200", cookie: op})
	var audit struct {
		Items []auditView `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &audit); err != nil {
		t.Fatal(err)
	}
	var got []string
	for i := len(audit.Items) - 1; i >= 0; i-- {
		a := audit.Items[i]
		if strings.HasPrefix(a.Action, "blocklist.") {
			got = append(got, a.User+" "+a.Action+" "+a.Target+" "+a.Result)
		}
	}
	want := []string{
		"op blocklist.add bad@evil.test success",
		"op blocklist.add bad@evil.test failure",
		"op blocklist.add co.uk failure",
		"root blocklist.add corp.test failure",
		"op blocklist.add partner.test failure",
		"root blocklist.add partner.test success",
		"op blocklist.add evil.test success",
		"op blocklist.add other@x.test success",
		"op blocklist.update bad@evil.test success",
		"op blocklist.update bad@evil.test success",
		"op blocklist.delete #" + fmt.Sprint(static.Items[0].ID) + " failure",
		"op blocklist.delete bad@evil.test success",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, a := range audit.Items {
		if a.Action == "blocklist.update" && a.Detail != "" && !strings.Contains(a.Detail, "action reject -> quarantine") && !strings.Contains(a.Detail, "expires") {
			t.Errorf("update detail %q", a.Detail)
		}
	}
}

func TestBlocklistNotConfigured(t *testing.T) {
	e := newEnv(t, nil)
	if rec := e.do(req{target: "/api/blocklist", noSpec: true}); rec.Code != 404 {
		t.Errorf("without a blocklist: %d", rec.Code)
	}
}
