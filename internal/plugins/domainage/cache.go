package domainage

import (
	"container/list"
	"encoding/json"
	"os"
	"sync"
	"time"
)

// The cache keeps lookup results in memory (LRU, bounded) and in a JSON
// file so that a restart does not ask the registries again. It is not in
// the gateway database: the plugin registry hands a built-in plugin only
// its settings, not the database handle, and the SQLite store has a single
// connection that the recorder needs on the mail path. A registration date
// does not change, so a small file written now and then is enough.

// entry is one cached result. Registered is zero for a domain without an
// answer (not found, no server, no date, or an error).
type entry struct {
	Domain     string    `json:"d"`
	Registered time.Time `json:"r,omitzero"`
	Expires    time.Time `json:"e"`
}

func (e entry) known() bool { return !e.Registered.IsZero() }

type cache struct {
	mu    sync.Mutex
	max   int
	ll    *list.List // front is most recently used; values are *entry
	m     map[string]*list.Element
	dirty bool
}

func newCache(max int) *cache {
	return &cache{max: max, ll: list.New(), m: map[string]*list.Element{}}
}

func (c *cache) get(domain string, now time.Time) (entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.m[domain]
	if !ok {
		return entry{}, false
	}
	e := el.Value.(*entry)
	if !now.Before(e.Expires) {
		c.ll.Remove(el)
		delete(c.m, domain)
		c.dirty = true
		return entry{}, false
	}
	c.ll.MoveToFront(el)
	return *e, true
}

func (c *cache) put(e entry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dirty = true
	if el, ok := c.m[e.Domain]; ok {
		*el.Value.(*entry) = e
		c.ll.MoveToFront(el)
		return
	}
	c.m[e.Domain] = c.ll.PushFront(&e)
	for c.ll.Len() > c.max {
		old := c.ll.Back()
		c.ll.Remove(old)
		delete(c.m, old.Value.(*entry).Domain)
	}
}

func (c *cache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

// save writes the unexpired entries, least recently used first, so that
// load restores the order. It does nothing when nothing changed.
func (c *cache) save(path string, now time.Time) error {
	c.mu.Lock()
	if !c.dirty {
		c.mu.Unlock()
		return nil
	}
	out := make([]entry, 0, c.ll.Len())
	for el := c.ll.Back(); el != nil; el = el.Prev() {
		if e := el.Value.(*entry); now.Before(e.Expires) {
			out = append(out, *e)
		}
	}
	c.dirty = false
	c.mu.Unlock()
	data, err := json.Marshal(out)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path, data); err != nil {
		c.mu.Lock()
		c.dirty = true
		c.mu.Unlock()
		return err
	}
	return nil
}

// load reads a file written by save. Entries that are expired or not
// well formed are dropped; the file is our own but may be damaged.
func (c *cache) load(path string, now time.Time, maxBytes int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > maxBytes {
		return errTooLarge
	}
	var in []entry
	if err := json.NewDecoder(f).Decode(&in); err != nil {
		return err
	}
	for _, e := range in {
		if e.Domain == "" || len(e.Domain) > 253 || !now.Before(e.Expires) {
			continue
		}
		c.put(e)
	}
	c.mu.Lock()
	c.dirty = false
	c.mu.Unlock()
	return nil
}
