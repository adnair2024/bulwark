package audit

import (
	"encoding/json"
	"errors"
)

// Report is a JSON report as written by --json.
type Report struct {
	Meta    Meta     `json:"meta"`
	Score   int      `json:"score"`
	Grade   string   `json:"grade"`
	Results []Result `json:"results"`
}

// ParseReport reads a JSON report written by --json.
func ParseReport(data []byte) (Report, error) {
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return Report{}, err
	}
	if len(r.Results) == 0 {
		return Report{}, errors.New("no results found; is this a bulwark --json report?")
	}
	return r, nil
}

// ChangeKind groups a check's change between two reports.
type ChangeKind int

const (
	Worse  ChangeKind = iota // a new FAIL or WARN (including a new check), or a WARN that became a FAIL
	Better                   // a FAIL or WARN that passes now, or a FAIL that became a WARN
	Other                    // anything else: SKIP/INFO changes, added or removed checks
)

// Change is one check whose status differs between two reports. Old or New
// is empty when the check is missing from that report.
type Change struct {
	Kind     ChangeKind
	ID       string
	Title    string
	Severity Severity
	Old, New Status
	Detail   string // from the newer report, or the older one if the check was removed
}

// Diff compares two reports.
type Diff struct {
	Old, New Report
	Changes  []Change // in the newer report's order, then checks it no longer has
}

// Count returns how many changes are of kind k.
func (d Diff) Count(k ChangeKind) int {
	n := 0
	for _, c := range d.Changes {
		if c.Kind == k {
			n++
		}
	}
	return n
}

// DiffReports lists the checks whose status changed from old to new.
func DiffReports(old, new Report) Diff {
	before := map[string]Result{}
	for _, r := range old.Results {
		before[r.ID] = r
	}
	d := Diff{Old: old, New: new}
	seen := map[string]bool{}
	for _, r := range new.Results {
		seen[r.ID] = true
		prev, had := before[r.ID]
		var was Status
		if had {
			was = prev.Status
		}
		if had && was == r.Status {
			continue
		}
		d.Changes = append(d.Changes, Change{changeKind(was, r.Status), r.ID, r.Title, r.Severity, was, r.Status, r.Detail})
	}
	for _, r := range old.Results {
		if !seen[r.ID] {
			d.Changes = append(d.Changes, Change{Other, r.ID, r.Title, r.Severity, r.Status, "", r.Detail})
		}
	}
	return d
}

// statusRank orders scored statuses from worst to best; SKIP, INFO and a
// missing check have no rank.
func statusRank(st Status) (int, bool) {
	switch st {
	case Fail:
		return 0, true
	case Warn:
		return 1, true
	case Pass:
		return 2, true
	}
	return 0, false
}

func changeKind(old, new Status) ChangeKind {
	nr, newScored := statusRank(new)
	or, oldScored := statusRank(old)
	switch {
	case newScored && new != Pass && (!oldScored || nr < or):
		return Worse
	case oldScored && newScored && nr > or:
		return Better
	}
	return Other
}
