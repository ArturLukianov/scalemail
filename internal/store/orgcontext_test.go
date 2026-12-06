package store

import (
	"context"
	"fmt"
	"testing"
)

func TestOrgContextVersions(t *testing.T) {
	eachDB(t, func(t *testing.T, s *DB) {
		ctx := context.Background()
		if _, _, ok, err := s.LoadOrgContext(ctx); ok || err != nil {
			t.Fatalf("empty store: ok=%v err=%v", ok, err)
		}
		at, err := s.SaveOrgContext(ctx, []byte(`{"name":"A"}`), "name changed")
		if err != nil {
			t.Fatal(err)
		}
		data, got, ok, err := s.LoadOrgContext(ctx)
		if err != nil || !ok || string(data) != `{"name":"A"}` || !got.Equal(at) {
			t.Fatalf("load: %q %v %v %v", data, got, ok, err)
		}
		if _, err := s.ResetOrgContext(ctx, "reset"); err != nil {
			t.Fatal(err)
		}
		if _, _, ok, _ := s.LoadOrgContext(ctx); ok {
			t.Error("still edited after a reset")
		}
		for i := range orgContextHistory + 5 {
			if _, err := s.SaveOrgContext(ctx, fmt.Appendf(nil, `{"name":"%d"}`, i), "x"); err != nil {
				t.Fatal(err)
			}
		}
		h, err := s.OrgContextHistory(ctx)
		if err != nil || len(h) != orgContextHistory || h[0].Data != fmt.Sprintf(`{"name":"%d"}`, orgContextHistory+4) {
			t.Errorf("history: %d entries, err %v", len(h), err)
		}
	})
}
