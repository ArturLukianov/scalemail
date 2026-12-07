package feeds

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"strings"
	"testing"
)

// TestMemory reports the heap used by feed sets. It is skipped unless
// SCALEMAIL_FEED_MEMORY is set, because it takes a few seconds:
//
//	SCALEMAIL_FEED_MEMORY=1 go test -run TestMemory -v ./internal/feeds/
//
// SCALEMAIL_FEED_FILES=openphish=/tmp/feed.txt,urlhaus=/tmp/recent.csv also
// measures downloaded files with the given adapters.
func TestMemory(t *testing.T) {
	if os.Getenv("SCALEMAIL_FEED_MEMORY") == "" {
		t.Skip("set SCALEMAIL_FEED_MEMORY=1 to measure")
	}
	getenv = func(string) string { return "testkey123456" }
	defer func() { getenv = os.Getenv }()

	measure := func(name, typ string, data []byte) {
		feed, err := New(FeedConfig{Name: typ, Type: typ, Path: "x"})
		if err != nil {
			t.Fatal(err)
		}
		before := heap()
		b := NewBuilder(newAllowList(nil))
		if err := feed.Parse(bytes.NewReader(data), b.Add); err != nil {
			t.Fatal(err)
		}
		s := b.Set()
		after := heap()
		n := s.Len()
		t.Logf("%-34s %8d indicators %8.1f MiB input %7.1f MiB heap %5.0f B/indicator",
			name, n, float64(len(data))/(1<<20), float64(after-before)/(1<<20), float64(after-before)/float64(max(n, 1)))
		runtime.KeepAlive(s)
	}

	if files := os.Getenv("SCALEMAIL_FEED_FILES"); files != "" {
		for _, kv := range strings.Split(files, ",") {
			typ, path, _ := strings.Cut(kv, "=")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			measure("file "+typ, typ, data)
		}
	}
	for _, n := range []int{100_000, 1_000_000} {
		measure(fmt.Sprintf("synthetic urlhaus csv, %d", n), "urlhaus", syntheticURLhaus(n))
		measure(fmt.Sprintf("synthetic threatfox csv, %d", n), "threatfox", syntheticThreatFox(n))
	}
}

func heap() uint64 {
	var ms runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

var tags = []string{"elf,Mozi", "exe,AsyncRAT", "zip,Lumma", "sh", "elf,Mirai,mips", "doc,Emotet", "js,SocGholish"}

// syntheticURLhaus writes n rows shaped like the URLhaus export: about half
// IP:port URLs as used by IoT botnets, half URLs on (compromised) domains.
func syntheticURLhaus(n int) []byte {
	r := rand.New(rand.NewPCG(1, 2))
	var b bytes.Buffer
	b.WriteString("# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n")
	for i := 0; i < n; i++ {
		var u string
		if i%2 == 0 {
			u = fmt.Sprintf("http://%d.%d.%d.%d:%d/i", r.IntN(223)+1, r.IntN(256), r.IntN(256), r.IntN(256), 1024+r.IntN(60000))
		} else {
			u = fmt.Sprintf("https://www.site%d.example/wp-content/uploads/2026/%02d/%x.zip", r.IntN(n), r.IntN(12)+1, r.Uint64())
		}
		fmt.Fprintf(&b, "\"%d\",\"2026-%02d-%02d 10:%02d:%02d\",\"%s\",\"online\",\"\",\"malware_download\",\"%s\",\"https://urlhaus.abuse.ch/url/%d/\",\"reporter%d\"\n",
			i, r.IntN(12)+1, r.IntN(28)+1, r.IntN(60), r.IntN(60), u, tags[r.IntN(len(tags))], i, r.IntN(50))
	}
	return b.Bytes()
}

// syntheticThreatFox writes n rows with ThreatFox's mix of types.
func syntheticThreatFox(n int) []byte {
	r := rand.New(rand.NewPCG(3, 4))
	var b bytes.Buffer
	b.WriteString(`# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"` + "\n")
	for i := 0; i < n; i++ {
		var v, typ, threat string
		switch i % 4 {
		case 0:
			v, typ, threat = fmt.Sprintf("%d.%d.%d.%d:%d", r.IntN(223)+1, r.IntN(256), r.IntN(256), r.IntN(256), r.IntN(65535)), "ip:port", "botnet_cc"
		case 1:
			v, typ, threat = fmt.Sprintf("c2-%x.example", r.Uint32()), "domain", "botnet_cc"
		case 2:
			v, typ, threat = fmt.Sprintf("http://drop-%x.example/gate.php", r.Uint32()), "url", "payload_delivery"
		default:
			v, typ, threat = fmt.Sprintf("%016x%016x%016x%016x", r.Uint64(), r.Uint64(), r.Uint64(), r.Uint64()), "sha256_hash", "payload"
		}
		fmt.Fprintf(&b, "\"2026-%02d-%02d 10:00:00\", \"%d\", \"%s\", \"%s\", \"%s\", \"win.x\", \"\", \"Family%d\", \"\", \"100\", \"\", \"\", \"0\", \"r\"\n",
			r.IntN(12)+1, r.IntN(28)+1, i, v, typ, threat, r.IntN(300))
	}
	return b.Bytes()
}
