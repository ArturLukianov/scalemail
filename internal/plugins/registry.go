// Package plugins is the registry of built-in plugins. Each built-in lives in
// its own sub-package, registers itself in init, and is linked into the
// gateway by a blank import in cmd/gateway.
package plugins

import (
	"fmt"
	"sort"
	"sync"

	"scalemail/internal/core"
)

// Factory builds a plugin from its settings. decode fills a struct from the
// "settings" block of the plugin's configuration entry; with no settings it
// leaves the struct as it is.
type Factory func(decode func(into any) error) (core.Plugin, error)

var (
	mu        sync.RWMutex
	factories = map[string]Factory{}
)

// Register makes a built-in plugin available under id. It panics on a
// duplicate, because that is a programming error found at start-up.
func Register(id string, f Factory) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := factories[id]; dup {
		panic("plugins: " + id + " registered twice")
	}
	factories[id] = f
}

func New(id string, decode func(into any) error) (core.Plugin, error) {
	mu.RLock()
	f, ok := factories[id]
	mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("plugins: no built-in plugin %q (have %v)", id, IDs())
	}
	return f(decode)
}

func IDs() []string {
	mu.RLock()
	defer mu.RUnlock()
	ids := make([]string, 0, len(factories))
	for id := range factories {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
