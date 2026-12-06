//go:build race

package milter

// The race detector allocates on its own, which spoils allocation counts.
const raceEnabled = true
