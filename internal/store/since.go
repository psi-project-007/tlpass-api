package store

import (
	"fmt"
	"strings"
	"time"
)

// sinceRanges are the updatedAt strings strictly after a sync time T, as two ranges of the
// LSI1 sort key. Times compare as strings, and entries saved before TPASS-212 have whole-second
// times ("…:05Z"), which sort after every microsecond time of the same second ("…:05.300000Z").
// So "after T" is: microsecond times later in T's own second [lo, hi], then everything after
// T's whole-second form (later), which leaves out a whole-second entry of T's second (it is
// not after T) and keeps every later second in either layout. A quiet poll reads nothing.
type sinceRanges struct {
	first  bool   // false when T is the last microsecond of its second
	lo, hi string // T + 1µs and the second's last microsecond, in TimeLayout
	later  string // T's second in the whole-second layout
}

func sinceRangesFor(since string) (sinceRanges, error) {
	t, err := time.Parse(TimeLayout, since)
	if err != nil {
		return sinceRanges{}, fmt.Errorf("since %q: %w", since, err)
	}
	t = t.UTC()
	sec := t.Truncate(time.Second)
	r := sinceRanges{
		lo:    t.Add(time.Microsecond).Format(TimeLayout),
		hi:    sec.Format("2006-01-02T15:04:05") + ".999999Z",
		later: sec.Format("2006-01-02T15:04:05Z"),
	}
	r.first = strings.Compare(r.lo, r.hi) <= 0
	return r, nil
}

// has reports whether an updatedAt is in the ranges, the same test the DynamoDB queries make.
func (r sinceRanges) has(u string) bool {
	return r.first && u >= r.lo && u <= r.hi || u > r.later
}
