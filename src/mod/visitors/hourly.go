package visitors

import "sort"

// HourBucket counts one UTC hour of traffic for the Visitors chart.
type HourBucket struct {
	Hour    int64  `json:"h"`             // hours since the Unix epoch (UTC)
	Hits    uint64 `json:"hits"`          // requests
	Blocked uint64 `json:"blocked"`       // requests Dunree itself refused
	New     uint32 `json:"new,omitempty"` // addresses seen for the first time in this hour
}

// bumpHourLocked counts one request in its hour. The list is kept sorted and bounded to hourKeep buckets.
func (t *Tracker) bumpHourLocked(ts int64, blocked, isNew bool) {
	h := ts / 3600
	n := len(t.hourly)
	var b *HourBucket
	if n > 0 && t.hourly[n-1].Hour == h {
		b = &t.hourly[n-1]
	} else if n > 0 && t.hourly[n-1].Hour > h {
		// a late event (the writer drains batches, or the clock stepped): use its bucket, or insert one in order
		i := sort.Search(n, func(i int) bool { return t.hourly[i].Hour >= h })
		if i < n && t.hourly[i].Hour == h {
			b = &t.hourly[i]
		} else {
			if h <= t.hourly[n-1].Hour-hourKeep {
				return // older than the window
			}
			t.hourly = append(t.hourly, HourBucket{})
			copy(t.hourly[i+1:], t.hourly[i:])
			t.hourly[i] = HourBucket{Hour: h}
			if len(t.hourly) > hourKeep {
				t.hourly = append(t.hourly[:0], t.hourly[len(t.hourly)-hourKeep:]...)
				i = sort.Search(len(t.hourly), func(i int) bool { return t.hourly[i].Hour >= h })
				if i >= len(t.hourly) || t.hourly[i].Hour != h {
					return
				}
			}
			b = &t.hourly[i]
		}
	} else {
		t.hourly = append(t.hourly, HourBucket{Hour: h})
		if len(t.hourly) > hourKeep {
			t.hourly = append(t.hourly[:0], t.hourly[len(t.hourly)-hourKeep:]...)
		}
		b = &t.hourly[len(t.hourly)-1]
	}
	b.Hits++
	if blocked {
		b.Blocked++
	}
	if isNew {
		b.New++
	}
}

// sanitizeHours drops damaged or duplicate buckets read from the file and bounds the list.
func sanitizeHours(in []HourBucket) []HourBucket {
	out := make([]HourBucket, 0, len(in))
	sort.Slice(in, func(i, j int) bool { return in[i].Hour < in[j].Hour })
	for _, b := range in {
		if b.Hour <= 0 || b.Blocked > b.Hits {
			continue
		}
		if n := len(out); n > 0 && out[n-1].Hour == b.Hour {
			continue
		}
		out = append(out, b)
	}
	if len(out) > hourKeep {
		out = out[len(out)-hourKeep:]
	}
	return out
}

// Hourly returns the last `hours` hours (oldest first) with empty hours filled in as zeros.
// now is a unix time in seconds.
func (t *Tracker) Hourly(now int64, hours int) []HourBucket {
	if hours < 1 {
		hours = 1
	}
	if hours > hourKeep {
		hours = hourKeep
	}
	cur := now / 3600
	out := make([]HourBucket, hours)
	for i := range out {
		out[i].Hour = cur - int64(hours-1-i)
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, b := range t.hourly {
		if i := int(b.Hour - out[0].Hour); i >= 0 && i < hours {
			out[i] = b
		}
	}
	return out
}
