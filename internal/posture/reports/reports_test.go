package reports

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

const sampleXML = `<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <version>1.0</version>
  <report_metadata>
    <org_name>Partner Test GmbH</org_name>
    <email>noreply-dmarc@partner.test</email>
    <report_id>r-2026-12-06-1</report_id>
    <date_range><begin>1796428800</begin><end>1796515199</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>Corp.Test</domain><adkim>s</adkim><aspf>s</aspf><p>reject</p><sp>reject</sp><pct>100</pct>
  </policy_published>
  <record>
    <row><source_ip>10.77.0.10</source_ip><count>42</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
    <identifiers><header_from>corp.test</header_from><envelope_from>corp.test</envelope_from></identifiers>
    <auth_results><dkim><domain>corp.test</domain><selector>lab</selector><result>pass</result></dkim>
      <spf><domain>corp.test</domain><scope>mfrom</scope><result>pass</result></spf></auth_results>
  </record>
  <record>
    <row><source_ip>198.51.100.7</source_ip><count>5</count>
      <policy_evaluated><disposition>reject</disposition><dkim>fail</dkim><spf>fail</spf>
        <reason><type>local_policy</type></reason></policy_evaluated></row>
    <identifiers><header_from>corp.test</header_from></identifiers>
    <auth_results><spf><domain>evil.test</domain><result>fail</result></spf></auth_results>
  </record>
  <record>
    <row><source_ip>not-an-ip</source_ip><count>1</count></row>
  </record>
  <extension><whatever deep="1"><x/></whatever></extension>
</feedback>`

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func zipOf(t *testing.T, files map[string][]byte, order ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range order {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(files[n])
	}
	zw.Close()
	return buf.Bytes()
}

// mailWith builds a report mail with one attachment.
func mailWith(ctype, name string, data []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString(data)
	var lines []string
	for len(b64) > 76 {
		lines = append(lines, b64[:76])
		b64 = b64[76:]
	}
	lines = append(lines, b64)
	return []byte("From: noreply-dmarc@partner.test\r\nTo: dmarc-reports@corp.test\r\nSubject: Report Domain: corp.test\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nThis is a DMARC report.\r\n" +
		"--b1\r\nContent-Type: " + ctype + "; name=\"" + name + "\"\r\nContent-Disposition: attachment; filename=\"" + name + "\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + strings.Join(lines, "\r\n") + "\r\n--b1--\r\n")
}

func TestParseDMARC(t *testing.T) {
	d, err := ParseDMARC(strings.NewReader(sampleXML), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if d.OrgName != "Partner Test GmbH" || d.ReportID != "r-2026-12-06-1" || d.Domain != "corp.test" || d.P != "reject" || d.ADKIM != "s" {
		t.Errorf("%+v", d)
	}
	if d.Begin != time.Unix(1796428800, 0).UTC() || len(d.Records) != 2 || d.Skipped != 1 {
		t.Fatalf("begin %v records %d skipped %d", d.Begin, len(d.Records), d.Skipped)
	}
	r := d.Records[0]
	if r.SourceIP.String() != "10.77.0.10" || r.Count != 42 || !r.Pass() || r.DKIMAuth[0].Selector != "lab" || r.SPFAuth[0].Scope != "mfrom" {
		t.Errorf("%+v", r)
	}
	if d.Records[1].Pass() || d.Records[1].Disposition != "reject" || d.Records[1].Reason != "local_policy" {
		t.Errorf("%+v", d.Records[1])
	}
}

func TestExtractFormats(t *testing.T) {
	xmlb := []byte(sampleXML)
	cases := map[string][]byte{
		"xml":        mailWith("text/xml", "partner.test!corp.test!1!2.xml", xmlb),
		"xml.gz":     mailWith("application/gzip", "partner.test!corp.test!1!2.xml.gz", gz(xmlb)),
		"zip":        mailWith("application/zip", "partner.test!corp.test!1!2.zip", zipOf(t, map[string][]byte{"readme.txt": []byte("hi"), "r.xml": xmlb, "second.xml": []byte("<x/>")}, "readme.txt", "r.xml", "second.xml")),
		"octet name": mailWith("application/octet-stream", "report.xml.gz", gz(xmlb)),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			f, err := Extract(raw, Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if f.DMARC == nil || len(f.DMARC.Records) != 2 {
				t.Fatalf("%+v", f)
			}
		})
	}
	// A message whose body is the gzip file itself.
	body := base64.StdEncoding.EncodeToString(gz(xmlb))
	raw := []byte("From: a@partner.test\r\nTo: dmarc-reports@corp.test\r\nContent-Type: application/gzip\r\nContent-Transfer-Encoding: base64\r\n\r\n" + body + "\r\n")
	f, err := Extract(raw, Limits{})
	if err != nil || f.DMARC == nil {
		t.Fatalf("body gzip: %v %+v", err, f)
	}
}

const sampleTLS = `{
  "organization-name": "Partner Test GmbH",
  "date-range": {"start-datetime": "2026-12-06T00:00:00Z", "end-datetime": "2026-12-06T23:59:59Z"},
  "contact-info": "tlsrpt@partner.test",
  "report-id": "tls-2026-12-06-1",
  "policies": [{
    "policy": {"policy-type": "sts", "policy-string": ["version: STSv1", "mode: enforce", "mx: mail.corp.test", "max_age: 86400"], "policy-domain": "corp.test", "mx-host": ["mail.corp.test"]},
    "summary": {"total-successful-session-count": 120, "total-failure-session-count": 3},
    "failure-details": [
      {"result-type": "certificate-expired", "sending-mta-ip": "10.77.0.30", "receiving-mx-hostname": "mail.corp.test", "receiving-ip": "10.77.0.10", "failed-session-count": 2},
      {"result-type": "starttls-not-supported", "sending-mta-ip": "10.77.0.30", "receiving-mx-hostname": "mail.corp.test", "failed-session-count": 1}
    ]
  }, {
    "policy": {"policy-type": "no-policy-found", "policy-domain": "other.example"},
    "summary": {"total-successful-session-count": 9, "total-failure-session-count": 0}
  }]
}`

func TestTLSReport(t *testing.T) {
	for name, raw := range map[string][]byte{
		"json":    mailWith("application/tlsrpt+json", "partner.test!corp.test!1!2!1.json", []byte(sampleTLS)),
		"json.gz": mailWith("application/tlsrpt+gzip", "partner.test!corp.test!1!2!1.json.gz", gz([]byte(sampleTLS))),
	} {
		t.Run(name, func(t *testing.T) {
			f, err := Extract(raw, Limits{})
			if err != nil {
				t.Fatal(err)
			}
			r := f.TLS
			if r == nil || r.OrgName != "Partner Test GmbH" || len(r.Policies) != 2 {
				t.Fatalf("%+v", f)
			}
			p := r.Policies[0]
			if p.Domain != "corp.test" || p.Success != 120 || p.Failure != 3 || len(p.Failures) != 2 || p.Failures[0].ResultType != "certificate-expired" || p.Failures[0].ReceivingIP != "10.77.0.10" {
				t.Errorf("%+v", p)
			}
		})
	}
}

func TestMalformed(t *testing.T) {
	for name, doc := range map[string]string{
		"not xml":        "hello",
		"wrong root":     "<html><body/></html>",
		"no metadata":    "<feedback><policy_published><domain>corp.test</domain></policy_published></feedback>",
		"bad dates":      strings.Replace(sampleXML, "<end>1796515199</end>", "<end>1</end>", 1),
		"unknown entity": strings.Replace(sampleXML, "Partner Test GmbH", "&evil;", 1),
		"bad charset":    strings.Replace(sampleXML, "UTF-8", "EBCDIC", 1),
		"unclosed":       sampleXML[:len(sampleXML)-20],
	} {
		if _, err := ParseDMARC(strings.NewReader(doc), Limits{}); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Extract([]byte("From: a@b.test\r\nContent-Type: text/plain\r\n\r\nno report here"), Limits{}); !errors.Is(err, ErrNoReport) {
		t.Errorf("plain mail: %v", err)
	}
	if _, err := ParseTLS([]byte(`{"organization-name":"x","report-id":"y","date-range":{"start-datetime":"bad"}}`), Limits{}); !errors.Is(err, ErrMalformed) {
		t.Error(err)
	}
	if _, err := ParseTLS([]byte(`[1,2,3]`), Limits{}); !errors.Is(err, ErrMalformed) {
		t.Error(err)
	}
}

// heapGrowth runs f and returns how much the heap grew (MiB).
func heapGrowth(f func()) float64 {
	runtime.GC()
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return float64(b.TotalAlloc-a.TotalAlloc) / (1 << 20)
}

func TestBillionLaughs(t *testing.T) {
	doc := `<?xml version="1.0"?>
<!DOCTYPE feedback [
 <!ENTITY lol "lol">
 <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
 <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
 <!ENTITY lol9 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
]>
<feedback><report_metadata><org_name>&lol9;</org_name></report_metadata></feedback>`
	start := time.Now()
	var err error
	grew := heapGrowth(func() { _, err = Extract(mailWith("text/xml", "r.xml", []byte(doc)), Limits{}) })
	if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "document type") {
		t.Fatalf("not refused: %v", err)
	}
	if grew > 5 || time.Since(start) > time.Second {
		t.Errorf("billion laughs cost %.1f MiB, %v", grew, time.Since(start))
	}
	// Without the DTD the entity reference is refused too.
	if _, err := ParseDMARC(strings.NewReader("<feedback><report_metadata><org_name>&lol9;</org_name></report_metadata></feedback>"), Limits{}); !errors.Is(err, ErrMalformed) {
		t.Error(err)
	}
}

func TestGzipBomb(t *testing.T) {
	// 64 MiB of zeros compress to about 64 KiB.
	var buf bytes.Buffer
	w, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zero := make([]byte, 1<<20)
	w.Write([]byte("<feedback>"))
	for range 64 {
		w.Write(zero)
	}
	w.Close()
	raw := mailWith("application/gzip", "bomb.xml.gz", buf.Bytes())
	start := time.Now()
	var err error
	grew := heapGrowth(func() { _, err = Extract(raw, Limits{}) })
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("bomb not refused: %v", err)
	}
	// The read stops at the 10 MiB limit: allocations stay near it, far
	// from the 64 MiB the bomb expands to.
	if grew > 40 || time.Since(start) > 3*time.Second {
		t.Errorf("gzip bomb cost %.1f MiB, %v", grew, time.Since(start))
	}
}

func TestZipBombs(t *testing.T) {
	big := bytes.Repeat([]byte{0}, 12<<20)
	raw := mailWith("application/zip", "bomb.zip", zipOf(t, map[string][]byte{"r.xml": big}, "r.xml"))
	if _, err := Extract(raw, Limits{}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("zip bomb: %v", err)
	}
	// Many entries are refused before the directory is parsed.
	files := map[string][]byte{}
	var order []string
	for i := range 100 {
		n := fmt.Sprintf("f%03d.txt", i)
		files[n], order = []byte("x"), append(order, n)
	}
	raw = mailWith("application/zip", "many.zip", zipOf(t, files, order...))
	if _, err := Extract(raw, Limits{}); !errors.Is(err, ErrZip) {
		t.Errorf("many entries: %v", err)
	}
	// A zip without a report file.
	raw = mailWith("application/zip", "empty.zip", zipOf(t, map[string][]byte{"a.txt": []byte("x")}, "a.txt"))
	if _, err := Extract(raw, Limits{}); !errors.Is(err, ErrZip) {
		t.Errorf("no report entry: %v", err)
	}
	// Garbage that claims to be a zip.
	raw = mailWith("application/zip", "bad.zip", []byte("PK\x03\x04garbage"))
	if _, err := Extract(raw, Limits{}); !errors.Is(err, ErrZip) {
		t.Errorf("garbage zip: %v", err)
	}
}

func TestOversizedAttachment(t *testing.T) {
	raw := mailWith("application/gzip", "r.xml.gz", bytes.Repeat([]byte("A"), 6<<20))
	if _, err := Extract(raw, Limits{}); !errors.Is(err, ErrPartTooLarge) {
		t.Errorf("%v", err)
	}
}

func TestRecordLimitAndStrings(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<feedback><report_metadata><org_name>` + strings.Repeat("O", 5000) + "‮" + `</org_name><report_id>x` + "\t\r\n" + `y</report_id><date_range><begin>1</begin><end>2</end></date_range></report_metadata><policy_published><domain>corp.test</domain><p>none</p></policy_published>`)
	for i := range 30 {
		fmt.Fprintf(&b, `<record><row><source_ip>192.0.2.%d</source_ip><count>1</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>corp.test</header_from></identifiers></record>`, i)
	}
	b.WriteString(`</feedback>`)
	d, err := ParseDMARC(strings.NewReader(b.String()), Limits{MaxRecords: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Records) != 10 || !d.Truncated {
		t.Errorf("records %d truncated %v", len(d.Records), d.Truncated)
	}
	if len(d.OrgName) > maxName || strings.ContainsRune(d.OrgName, '‮') || d.ReportID != "x y" {
		t.Errorf("strings not cleaned: %d %q", len(d.OrgName), d.ReportID)
	}
}

func TestDefaultRecordLimit(t *testing.T) {
	var b bytes.Buffer
	b.WriteString(`<feedback><report_metadata><org_name>o</org_name><report_id>i</report_id><date_range><begin>1</begin><end>2</end></date_range></report_metadata><policy_published><domain>corp.test</domain><p>none</p></policy_published>`)
	rec := `<record><row><source_ip>192.0.2.1</source_ip><count>1</count></row></record>`
	for range 25000 {
		b.WriteString(rec)
	}
	b.WriteString(`</feedback>`)
	start := time.Now()
	d, err := ParseDMARC(&b, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Records) != DefaultLimits.MaxRecords || !d.Truncated {
		t.Errorf("%d records", len(d.Records))
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}
