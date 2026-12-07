package api

import (
	"net/http"
	"time"

	"scalemail/internal/campaigns"
	"scalemail/internal/core"
	"scalemail/internal/store"
)

// Campaigns are clusters of related flagged mail in a window, computed from
// stored data on every request (internal/campaigns). An ID is stable while
// its campaign's oldest message stays in the window.

const (
	// campaignScan bounds the messages read for one request.
	campaignScan = 2000
	// campaignMessages bounds the members listed in the detail.
	campaignMessages = 200
)

type campaignList struct {
	Items []campaigns.Campaign `json:"items"`
	// Scanned is how many messages were clustered; Truncated says the
	// window had more and the oldest were left out.
	Scanned   int  `json:"scanned"`
	Truncated bool `json:"truncated"`
}

type campaignDetail struct {
	campaigns.Campaign
	MessageList []messageSummary `json:"message_list"`
}

func (s *server) org() *core.OrgContext {
	if s.opts.Context != nil {
		if st := s.opts.Context.State(); st.Context != nil {
			return st.Context
		}
	}
	if s.opts.Config != nil {
		return &s.opts.Config.Context
	}
	return nil
}

// windowMessages reads the messages of the request's window that
// clustering needs, or answers with an error.
func (s *server) windowMessages(w http.ResponseWriter, r *http.Request) ([]store.Message, bool, bool) {
	win, _, ok := window(r)
	if !ok {
		writeError(w, http.StatusBadRequest, badSince)
		return nil, false, false
	}
	to := time.Now().UTC()
	msgs, more, err := s.opts.Store.CampaignMessages(r.Context(), to.Add(-win), to.Add(time.Second), campaignScan)
	if err != nil {
		s.internalError(w, r, err)
		return nil, false, false
	}
	return msgs, more, true
}

// flagged clusters the messages and keeps the campaigns with at least one
// tagged, quarantined or rejected message.
func (s *server) flagged(msgs []store.Message) []campaigns.Campaign {
	out := []campaigns.Campaign{}
	for _, c := range campaigns.Cluster(msgs, s.org()) {
		if c.Flagged {
			out = append(out, c)
		}
	}
	return out
}

func (s *server) listCampaigns(w http.ResponseWriter, r *http.Request) {
	msgs, more, ok := s.windowMessages(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, campaignList{Items: s.flagged(msgs), Scanned: len(msgs), Truncated: more})
}

func (s *server) getCampaign(w http.ResponseWriter, r *http.Request) {
	msgs, _, ok := s.windowMessages(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	for _, c := range s.flagged(msgs) {
		if c.ID != id {
			continue
		}
		byID := make(map[string]int, len(msgs))
		for i := range msgs {
			byID[msgs[i].ID] = i
		}
		d := campaignDetail{Campaign: c, MessageList: []messageSummary{}}
		for _, mid := range c.MessageIDs {
			if len(d.MessageList) == campaignMessages {
				break
			}
			d.MessageList = append(d.MessageList, toSummary(&msgs[byID[mid]]))
		}
		writeJSON(w, http.StatusOK, d)
		return
	}
	writeError(w, http.StatusNotFound, "no such campaign in this window")
}
