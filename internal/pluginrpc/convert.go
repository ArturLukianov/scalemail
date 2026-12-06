// Package pluginrpc carries the core.Plugin interface over gRPC. Client makes
// a remote plugin look like a built-in one to the pipeline; Serve exposes any
// core.Plugin as a gRPC service, so a plugin can move out of the gateway
// process without being rewritten.
package pluginrpc

import (
	pb "mailgate/gen/mailgate/plugin/v1"
	"mailgate/internal/core"
)

// The enums in core have the same numeric values as in plugin.proto, so they
// are converted by a cast. TestEnumsMatch fails if they drift apart.

func envelopeToPB(e core.Envelope) *pb.Envelope {
	return &pb.Envelope{
		ClientIp:       e.ClientIP,
		ClientHostname: e.ClientHostname,
		Helo:           e.Helo,
		MailFrom:       e.MailFrom,
		RcptTo:         e.RcptTo,
		Tls:            e.TLS,
		TlsVersion:     e.TLSVersion,
		TlsCipher:      e.TLSCipher,
		AuthUser:       e.AuthUser,
	}
}

func envelopeFromPB(e *pb.Envelope) core.Envelope {
	return core.Envelope{
		ClientIP:       e.GetClientIp(),
		ClientHostname: e.GetClientHostname(),
		Helo:           e.GetHelo(),
		MailFrom:       e.GetMailFrom(),
		RcptTo:         e.GetRcptTo(),
		TLS:            e.GetTls(),
		TLSVersion:     e.GetTlsVersion(),
		TLSCipher:      e.GetTlsCipher(),
		AuthUser:       e.GetAuthUser(),
	}
}

func artifactsToPB(in []core.Artifact) []*pb.Artifact {
	out := make([]*pb.Artifact, 0, len(in))
	for _, a := range in {
		out = append(out, &pb.Artifact{
			Id:         a.ID,
			Type:       pb.ArtifactType(a.Type),
			Value:      a.Value,
			Normalized: a.Normalized,
			Source:     a.Source,
			Location:   a.Location,
			Attrs:      a.Attrs,
		})
	}
	return out
}

func artifactsFromPB(in []*pb.Artifact) []core.Artifact {
	out := make([]core.Artifact, 0, len(in))
	for _, a := range in {
		out = append(out, core.Artifact{
			ID:         a.GetId(),
			Type:       core.ArtifactType(a.GetType()),
			Value:      a.GetValue(),
			Normalized: a.GetNormalized(),
			Source:     a.GetSource(),
			Location:   a.GetLocation(),
			Attrs:      a.GetAttrs(),
		})
	}
	return out
}

func findingsToPB(in []core.Finding) []*pb.Finding {
	out := make([]*pb.Finding, 0, len(in))
	for _, f := range in {
		out = append(out, &pb.Finding{
			RuleId:      f.RuleID,
			Severity:    pb.Severity(f.Severity),
			Score:       int32(f.Score),
			Title:       f.Title,
			Evidence:    f.Evidence,
			ArtifactIds: f.ArtifactIDs,
			Action:      pb.Action(f.Action),
			Plugin:      f.Plugin,
		})
	}
	return out
}

func findingsFromPB(in []*pb.Finding) []core.Finding {
	out := make([]core.Finding, 0, len(in))
	for _, f := range in {
		out = append(out, core.Finding{
			RuleID:      f.GetRuleId(),
			Severity:    core.Severity(f.GetSeverity()),
			Score:       int(f.GetScore()),
			Title:       f.GetTitle(),
			Evidence:    f.GetEvidence(),
			ArtifactIDs: f.GetArtifactIds(),
			Action:      core.Action(f.GetAction()),
			Plugin:      f.GetPlugin(),
		})
	}
	return out
}

func messageToPB(m *core.Message) *pb.MessageContext {
	return &pb.MessageContext{
		Id:          m.ID,
		Direction:   pb.Direction(m.Direction),
		Envelope:    envelopeToPB(m.Envelope),
		Raw:         m.Raw,
		Artifacts:   artifactsToPB(m.Artifacts),
		Annotations: m.Annotations,
		Findings:    findingsToPB(m.Findings),
		Score:       int32(m.Score),
	}
}

func messageFromPB(m *pb.MessageContext) *core.Message {
	return &core.Message{
		ID:          m.GetId(),
		Direction:   core.Direction(m.GetDirection()),
		Envelope:    envelopeFromPB(m.GetEnvelope()),
		Raw:         m.GetRaw(),
		Artifacts:   artifactsFromPB(m.GetArtifacts()),
		Annotations: m.GetAnnotations(),
		Findings:    findingsFromPB(m.GetFindings()),
		Score:       int(m.GetScore()),
	}
}

func deltaToPB(d core.Delta) *pb.Delta {
	return &pb.Delta{
		Artifacts:   artifactsToPB(d.Artifacts),
		Annotations: d.Annotations,
		Findings:    findingsToPB(d.Findings),
		Metrics:     d.Metrics,
	}
}

func deltaFromPB(d *pb.Delta) core.Delta {
	return core.Delta{
		Artifacts:   artifactsFromPB(d.GetArtifacts()),
		Annotations: d.GetAnnotations(),
		Findings:    findingsFromPB(d.GetFindings()),
		Metrics:     d.GetMetrics(),
	}
}

func infoToPB(i core.PluginInfo) *pb.PluginInfo {
	out := &pb.PluginInfo{Name: i.Name, Version: i.Version, Description: i.Description}
	for _, r := range i.Rules {
		out.Rules = append(out.Rules, &pb.RuleInfo{
			Id:              r.ID,
			Description:     r.Description,
			DefaultSeverity: pb.Severity(r.DefaultSeverity),
		})
	}
	return out
}

func infoFromPB(i *pb.PluginInfo) core.PluginInfo {
	out := core.PluginInfo{Name: i.GetName(), Version: i.GetVersion(), Description: i.GetDescription()}
	for _, r := range i.GetRules() {
		out.Rules = append(out.Rules, core.RuleInfo{
			ID:              r.GetId(),
			Description:     r.GetDescription(),
			DefaultSeverity: core.Severity(r.GetDefaultSeverity()),
		})
	}
	return out
}
