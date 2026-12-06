package pipeline

import "github.com/oklog/ulid/v2"

// NewID returns a message ID: a ULID, so IDs sort by arrival time, are unique
// across restarts, and are safe to use as file names.
func NewID() string {
	return ulid.Make().String()
}
