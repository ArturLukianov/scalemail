package feeds

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// readCSV reads the CSV dialect of the abuse.ch exports: a block of '#'
// comment lines, the last of which names the columns ("# id,dateadded,url,
// ..."), then quoted records, in ThreatFox with ", " between fields. The
// columns are found by name so that a reordered export still parses; if the
// export has no header comment, a plain first row with the names is accepted,
// and failing both the documented order in fallback is used.
//
// row is called with a lookup function for the current record.
func readCSV(r io.Reader, key string, fallback []string, row func(col func(name string) string)) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var header []string
	var first string
	for {
		line, err := br.ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#") {
			if cols := splitHeader(strings.TrimPrefix(t, "#")); contains(cols, key) {
				header = cols
			}
		} else if t != "" {
			first = line
			break
		}
		if err == io.EOF {
			break
		}
	}
	cr := csv.NewReader(io.MultiReader(strings.NewReader(first), br))
	cr.Comment = '#'
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.TrimLeadingSpace = true
	cr.ReuseRecord = true

	var idx map[string]int
	setHeader := func(cols []string) {
		idx = make(map[string]int, len(cols))
		for i, c := range cols {
			idx[c] = i
		}
	}
	if header != nil {
		setHeader(header)
	} else {
		setHeader(fallback)
	}
	var rec []string
	col := func(name string) string {
		if i, ok := idx[name]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	firstRow := header == nil
	for {
		var err error
		rec, err = cr.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				continue // one broken record does not spoil the file
			}
			return fmt.Errorf("csv: %w", err)
		}
		if firstRow {
			firstRow = false
			if cols := normCols(rec); contains(cols, key) {
				setHeader(cols)
				continue
			}
		}
		row(col)
	}
}

func splitHeader(s string) []string {
	cr := csv.NewReader(strings.NewReader(s))
	cr.TrimLeadingSpace = true
	cr.LazyQuotes = true
	rec, err := cr.Read()
	if err != nil {
		return nil
	}
	return normCols(rec)
}

func normCols(rec []string) []string {
	out := make([]string, len(rec))
	for i, c := range rec {
		out[i] = strings.ToLower(strings.TrimSpace(c))
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// parseFeedTime accepts the time formats seen in feeds; zero if none fits.
func parseFeedTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02 15:04:05", time.RFC3339, "2006-01-02 15:04:05 MST", "2006-01-02"} {
		if t, err := time.Parse(layout, strings.TrimSuffix(s, " UTC")); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
