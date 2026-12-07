package reports

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"testing"
	"time"

	"scalemail/internal/core"
	"scalemail/internal/posture"
	rp "scalemail/internal/posture/reports"
)

type fakeSink struct {
	addrs   []string
	deliver bool
	got     []rp.Found
	meta    []posture.ReportMeta
}

func (f *fakeSink) ReportAddresses() []string { return f.addrs }
func (f *fakeSink) DeliverReports() bool      { return f.deliver }
func (f *fakeSink) ReportDomain(x rp.Found) string {
	if x.DMARC != nil && x.DMARC.Domain == "corp.test" {
		return "corp.test"
	}
	return ""
}
func (f *fakeSink) SubmitReport(x rp.Found, m posture.ReportMeta) bool {
	f.got, f.meta = append(f.got, x), append(f.meta, m)
	return true
}

const xmlDoc = `<feedback><report_metadata><org_name>Partner</org_name><report_id>1</report_id><date_range><begin>1</begin><end>2</end></date_range></report_metadata>` +
	`<policy_published><domain>DOMAIN</domain><p>reject</p></policy_published>` +
	`<record><row><source_ip>10.77.0.10</source_ip><count>3</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row></record></feedback>`

func reportMail(rcpt string, attachment []byte) *core.Message {
	raw := "From: reports@partner.test\r\nTo: " + rcpt + "\r\nSubject: report\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: application/gzip; name=r.xml.gz\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString(attachment) + "\r\n"
	return &core.Message{ID: "M1", Direction: core.Inbound, Raw: []byte(raw), ReceivedAt: time.Now(),
		Envelope:    core.Envelope{RcptTo: []string{rcpt}},
		Annotations: map[string]string{"auth.dmarc": "pass"}}
}

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.Bytes()
}

func TestPlugin(t *testing.T) {
	ctx := context.Background()
	sink := &fakeSink{addrs: []string{"dmarc-reports@corp.test"}, deliver: true}
	p := New(0, 0)

	// Without a sink nothing happens.
	d, _ := p.Process(ctx, reportMail("dmarc-reports@corp.test", gz(xmlDoc)))
	if len(d.Annotations) != 0 {
		t.Fatal("works without a sink")
	}
	p.SetSink(sink)

	// Not addressed to a report address: untouched.
	d, _ = p.Process(ctx, reportMail("alice@corp.test", gz(xmlDoc)))
	if len(d.Annotations) != 0 || len(sink.got) != 0 {
		t.Fatal("parsed mail for alice")
	}

	m := reportMail("<DMARC-Reports@corp.test>", gz(stringsReplace(xmlDoc, "DOMAIN", "corp.test")))
	d, err := p.Process(ctx, m)
	if err != nil {
		t.Fatal(err)
	}
	if d.Annotations["reports.status"] != "accepted" || d.Annotations["reports.kind"] != "dmarc" || d.Annotations["reports.authenticated"] != "true" {
		t.Errorf("%v", d.Annotations)
	}
	if len(d.Findings) != 0 {
		t.Error("the plugin must never add findings")
	}
	if len(sink.got) != 1 || sink.meta[0].DMARCResult != "pass" || sink.meta[0].FromDomain != "partner.test" || sink.meta[0].MessageID != "M1" {
		t.Errorf("sink %+v", sink.meta)
	}
	if _, ok := d.Annotations[AnnotationDiscard]; ok {
		t.Error("discard with deliver: true")
	}

	// Somebody else's domain: parsed, not stored.
	d, _ = p.Process(ctx, reportMail("dmarc-reports@corp.test", gz(stringsReplace(xmlDoc, "DOMAIN", "other.example"))))
	if d.Annotations["reports.status"] != "ignored" || len(sink.got) != 1 {
		t.Errorf("%v", d.Annotations)
	}

	// A bomb: refused, a note, no finding.
	big := make([]byte, 11<<20)
	d, _ = p.Process(ctx, reportMail("dmarc-reports@corp.test", gz("<feedback>"+string(big))))
	if d.Annotations["reports.status"] != "error" || d.Annotations["reports.error"] == "" || len(d.Findings) != 0 {
		t.Errorf("%v", d.Annotations)
	}

	// deliver: false discards only when every recipient is a report address.
	sink.deliver = false
	d, _ = p.Process(ctx, reportMail("dmarc-reports@corp.test", gz(stringsReplace(xmlDoc, "DOMAIN", "corp.test"))))
	if d.Annotations[AnnotationDiscard] != "true" {
		t.Error("not discarded")
	}
	m = reportMail("dmarc-reports@corp.test", gz(stringsReplace(xmlDoc, "DOMAIN", "corp.test")))
	m.Envelope.RcptTo = append(m.Envelope.RcptTo, "alice@corp.test")
	d, _ = p.Process(ctx, m)
	if _, ok := d.Annotations[AnnotationDiscard]; ok {
		t.Error("discarded mail that also goes to alice")
	}

	// Outbound mail is never looked at.
	m = reportMail("dmarc-reports@corp.test", gz(xmlDoc))
	m.Direction = core.Outbound
	if d, _ := p.Process(ctx, m); len(d.Annotations) != 0 {
		t.Error("outbound parsed")
	}
}

func stringsReplace(s, old, new string) string {
	return string(bytes.ReplaceAll([]byte(s), []byte(old), []byte(new)))
}
