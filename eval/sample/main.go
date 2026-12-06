// Command sample draws a labelled, reproducible sample from the corpora that
// eval/fetch.sh downloaded and writes it as one .eml file per message under
// OUT/ham, OUT/spam and OUT/phishing, the layout cmd/replay reads.
//
// The messages are hostile data: they are copied byte for byte and never
// parsed beyond finding message boundaries in mbox files.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// maxMessage skips the rare huge message: replay would refuse it anyway.
const maxMessage = 10 << 20

// item is one message of a corpus: a file, or a range of an mbox.
type item struct {
	source string // corpus name, e.g. spamassassin/easy_ham
	id     string // file name or mbox:index
	data   []byte
}

// pool is where a label's messages come from.
type pool struct {
	label   string
	sources []string // directories of one-message files, or mbox files
}

func main() {
	corpora := flag.String("corpora", "eval/corpora", "directory filled by eval/fetch.sh")
	n := flag.Int("n", 200, "sample size over all labels")
	hamShare := flag.Float64("ham", 0.5, "share of ham in the sample")
	spamShare := flag.Float64("spam", 0.25, "share of spam in the sample")
	seed := flag.Uint64("seed", 1, "random seed; the same seed and corpora give the same sample")
	enron := flag.Bool("enron", false, "add the Enron maildirs (eval/fetch.sh --enron) to the ham pool")
	out := flag.String("out", "", "output directory (must not exist)")
	flag.Parse()
	if *out == "" || *n < 3 || *hamShare+*spamShare >= 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*corpora, *out, *n, *hamShare, *spamShare, *seed, *enron); err != nil {
		fmt.Fprintln(os.Stderr, "sample:", err)
		os.Exit(1)
	}
}

func run(corpora, out string, n int, hamShare, spamShare float64, seed uint64, enron bool) error {
	if _, err := os.Stat(out); err == nil {
		return fmt.Errorf("%s exists", out)
	}
	sa := filepath.Join(corpora, "spamassassin")
	pools := []pool{
		{"ham", []string{
			filepath.Join(sa, "20030228_easy_ham/easy_ham"),
			filepath.Join(sa, "20030228_easy_ham_2/easy_ham_2"),
			filepath.Join(sa, "20030228_hard_ham/hard_ham"),
		}},
		{"spam", []string{
			filepath.Join(sa, "20030228_spam/spam"),
			filepath.Join(sa, "20050311_spam_2/spam_2"),
		}},
		{"phishing", []string{
			filepath.Join(corpora, "nazario/phishing-2023.mbox"),
			filepath.Join(corpora, "nazario/phishing-2024.mbox"),
			filepath.Join(corpora, "nazario/phishing-2025.mbox"),
		}},
	}
	if enron {
		pools[0].sources = append(pools[0].sources, filepath.Join(corpora, "enron/maildir"))
	}
	nHam := int(float64(n)*hamShare + 0.5)
	nSpam := int(float64(n)*spamShare + 0.5)
	want := map[string]int{"ham": nHam, "spam": nSpam, "phishing": n - nHam - nSpam}

	rng := rand.New(rand.NewPCG(seed, 0x6d61696c67617465))
	mf, err := createManifest(out)
	if err != nil {
		return err
	}
	defer mf.Close()
	w := csv.NewWriter(mf)
	_ = w.Write([]string{"label", "file", "source", "id", "sha256", "size"})
	for _, p := range pools {
		var all []item
		for _, s := range p.sources {
			items, err := load(s, corpora)
			if err != nil {
				return err
			}
			all = append(all, items...)
		}
		all = dedupe(all)
		k := want[p.label]
		if k > len(all) {
			return fmt.Errorf("%s: want %d messages, the corpora have %d", p.label, k, len(all))
		}
		rng.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
		dir := filepath.Join(out, p.label)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		perSource := map[string]int{}
		for i, it := range all[:k] {
			name := fmt.Sprintf("%s-%04d.eml", p.label, i+1)
			if err := os.WriteFile(filepath.Join(dir, name), it.data, 0o644); err != nil {
				return err
			}
			sum := sha256.Sum256(it.data)
			_ = w.Write([]string{p.label, name, it.source, it.id, hex.EncodeToString(sum[:]), strconv.Itoa(len(it.data))})
			perSource[it.source]++
		}
		fmt.Fprintf(os.Stderr, "sample: %s: %d of %d (", p.label, k, len(all))
		keys := make([]string, 0, len(perSource))
		for s := range perSource {
			keys = append(keys, s)
		}
		slices.Sort(keys)
		for i, s := range keys {
			if i > 0 {
				fmt.Fprint(os.Stderr, ", ")
			}
			fmt.Fprintf(os.Stderr, "%s %d", s, perSource[s])
		}
		fmt.Fprintln(os.Stderr, ")")
	}
	w.Flush()
	return w.Error()
}

func createManifest(out string) (*os.File, error) {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return nil, err
	}
	return os.Create(filepath.Join(out, "manifest.csv"))
}

// load reads a directory of one-message files (SpamAssassin, Enron maildir)
// or an mbox file.
func load(path, corpora string) ([]item, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("%w (run eval/fetch.sh first)", err)
	}
	rel, _ := filepath.Rel(corpora, path)
	if !st.IsDir() {
		return splitMbox(path, rel)
	}
	var items []item
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// "cmds" in the SpamAssassin archives is the list of deletions
		// made by the curator, not a message.
		if !d.Type().IsRegular() || d.Name() == "cmds" || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxMessage || info.Size() == 0 {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		id, _ := filepath.Rel(path, p)
		items = append(items, item{source: rel, id: id, data: data})
		return nil
	})
	return items, err
}

// splitMbox cuts an mbox at "From " lines that start the file or follow an
// empty line. The "From " line itself is dropped; replay would drop it too.
func splitMbox(path, rel string) ([]item, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var (
		items []item
		cur   bytes.Buffer
		in    bool
		blank = true
	)
	flush := func() {
		if in && cur.Len() > 0 && cur.Len() <= maxMessage {
			items = append(items, item{source: rel, id: "mbox:" + strconv.Itoa(len(items)+1), data: slices.Clone(cur.Bytes())})
		}
		cur.Reset()
	}
	r := bufio.NewReaderSize(f, 1<<20)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			if blank && bytes.HasPrefix(line, []byte("From ")) {
				flush()
				in = true
			} else if in {
				cur.Write(line)
			}
			blank = len(bytes.TrimRight(line, "\r\n")) == 0
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	flush()
	return items, nil
}

// dedupe drops byte-identical messages (the SpamAssassin sets overlap a
// little), keeping the first.
func dedupe(items []item) []item {
	seen := map[[32]byte]bool{}
	out := items[:0]
	for _, it := range items {
		h := sha256.Sum256(it.data)
		if seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, it)
	}
	return out
}
