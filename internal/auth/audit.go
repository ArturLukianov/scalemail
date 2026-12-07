package auth

import (
	"context"
	"time"

	"scalemail/internal/store"
)

// Audit actions.
const (
	ActionLogin           = "login"
	ActionLogout          = "logout"
	ActionPasswordChange  = "password.change"
	ActionRelease         = "message.release"
	ActionDelete          = "message.delete"
	ActionContextUpdate   = "context.update"
	ActionContextReset    = "context.reset"
	ActionUserCreate      = "user.create"
	ActionUserRole        = "user.role"
	ActionUserDisable     = "user.disable"
	ActionUserEnable      = "user.enable"
	ActionUserPassword    = "user.password"
	ActionUserDelete      = "user.delete"
	ActionBlocklistAdd    = "blocklist.add"
	ActionBlocklistUpdate = "blocklist.update"
	ActionBlocklistDelete = "blocklist.delete"
	ActionPostureCheck    = "posture.check"
)

// AuditActions lists every action, for the API's filter.
var AuditActions = []string{
	ActionLogin, ActionLogout, ActionPasswordChange, ActionRelease, ActionDelete,
	ActionContextUpdate, ActionContextReset, ActionUserCreate, ActionUserRole,
	ActionUserDisable, ActionUserEnable, ActionUserPassword, ActionUserDelete,
	ActionBlocklistAdd, ActionBlocklistUpdate, ActionBlocklistDelete, ActionPostureCheck,
}

// Audit results.
const (
	ResultSuccess   = "success"
	ResultFailure   = "failure"
	ResultThrottled = "throttled"
)

// AuditEntry is one line of the audit log.
type AuditEntry struct {
	ID       uint
	Time     time.Time
	User     string
	Action   string
	Target   string
	Result   string
	ClientIP string
	Detail   string
}

// Audit records an action. A failure to write is logged, not returned: the
// action itself has happened.
func (s *Service) Audit(ctx context.Context, user, action, target, result, client, detail string) {
	s.audit(ctx, user, action, target, result, client, detail)
}

func (s *Service) audit(ctx context.Context, user, action, target, result, client, detail string) {
	e := &store.AuditEntry{Time: s.now(), UserName: user, Action: action, Target: target, Result: result, ClientIP: client, Detail: detail}
	// The request may have been cancelled after the action took effect.
	ctx = context.WithoutCancel(ctx)
	if err := s.st.AddAudit(ctx, e, s.cfg.AuditKeep); err != nil {
		s.log.Error("auth: audit entry not stored", "action", action, "error", err)
	}
}

type AuditPage struct {
	Items      []AuditEntry
	NextCursor string
}

func (s *Service) ListAudit(ctx context.Context, f store.AuditFilter) (AuditPage, error) {
	p, err := s.st.ListAudit(ctx, f)
	if err != nil {
		return AuditPage{}, err
	}
	out := AuditPage{Items: make([]AuditEntry, 0, len(p.Items)), NextCursor: p.NextCursor}
	for _, e := range p.Items {
		out.Items = append(out.Items, AuditEntry{ID: e.ID, Time: e.Time, User: e.UserName, Action: e.Action, Target: e.Target, Result: e.Result, ClientIP: e.ClientIP, Detail: e.Detail})
	}
	return out, nil
}
