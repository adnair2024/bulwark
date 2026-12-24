package audit

import (
	"strings"
	"testing"
)

func report(score int, grade string, results ...Result) Report {
	return Report{Meta: Meta{Hostname: "testbox", Timestamp: "2026-12-01 10:00 UTC"}, Score: score, Grade: grade, Results: results}
}

func res(id string, st Status) Result {
	return Result{ID: id, Title: "Title " + id, Severity: Medium, Status: st, Detail: "Detail " + id + " " + string(st)}
}

func TestDiffReportsClassifiesChanges(t *testing.T) {
	old := report(70, "C",
		res("SSH-01", Pass), res("SSH-02", Fail), res("SSH-03", Warn), res("SSH-04", Warn),
		res("KRN-01", Fail), res("KRN-02", Skip), res("OLD-01", Fail), res("NET-01", Pass))
	new := report(80, "B",
		res("SSH-01", Fail), res("SSH-02", Pass), res("SSH-03", Fail), res("SSH-04", Warn),
		res("KRN-01", Skip), res("KRN-02", Warn), res("NEW-01", Fail), res("NEW-02", Pass),
		res("NET-01", Pass))
	d := DiffReports(old, new)
	want := map[string]ChangeKind{
		"SSH-01": Worse,  // PASS -> FAIL
		"SSH-02": Better, // FAIL -> PASS
		"SSH-03": Worse,  // WARN -> FAIL
		"KRN-01": Other,  // FAIL -> SKIP can't be called fixed
		"KRN-02": Worse,  // SKIP -> WARN is a new finding
		"NEW-01": Worse,  // new check that fails
		"NEW-02": Other,  // new check that passes
		"OLD-01": Other,  // removed check
	}
	got := map[string]ChangeKind{}
	var order []string
	for _, c := range d.Changes {
		got[c.ID] = c.Kind
		order = append(order, c.ID)
	}
	if len(got) != len(want) {
		t.Errorf("changes = %v, want %d of them (unchanged SSH-04 and NET-01 left out)", order, len(want))
	}
	for id, k := range want {
		if got[id] != k {
			t.Errorf("%s kind = %d, want %d", id, got[id], k)
		}
	}
	if order[len(order)-1] != "OLD-01" {
		t.Errorf("removed checks should come last: %v", order)
	}
	if d.Count(Worse) != 4 || d.Count(Better) != 1 || d.Count(Other) != 3 {
		t.Errorf("counts worse %d better %d other %d", d.Count(Worse), d.Count(Better), d.Count(Other))
	}
}

func TestFailToWarnIsBetter(t *testing.T) {
	d := DiffReports(report(0, "F", res("A-01", Fail)), report(50, "F", res("A-01", Warn)))
	if len(d.Changes) != 1 || d.Changes[0].Kind != Better {
		t.Errorf("changes = %+v", d.Changes)
	}
}

func TestRenderDiff(t *testing.T) {
	old := report(70, "C", res("SSH-01", Pass), res("SSH-02", Fail), res("OLD-01", Pass))
	new := report(65, "D", res("SSH-01", Fail), res("SSH-02", Pass), res("NEW-01", Pass))
	new.Meta.Timestamp = "2026-12-24 10:00 UTC"
	out := RenderDiff(DiffReports(old, new), false)
	for _, want := range []string{
		"Score: 70 (C) -> 65 (D), -5",
		"== New problems (1) ==",
		"SSH-01   PASS -> FAIL  Title SSH-01",
		"Detail SSH-01 FAIL",
		"== Fixed or improved (1) ==",
		"SSH-02   FAIL -> PASS",
		"NEW-01   none -> PASS  Title NEW-01 (new check)",
		"OLD-01   PASS -> none  Title OLD-01 (not in the new report)",
		"New: testbox, 2026-12-24 10:00 UTC",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, "different hosts") {
		t.Errorf("unexpected output:\n%s", out)
	}
}

func TestRenderDiffNoChangesAndOtherHost(t *testing.T) {
	old := report(90, "A", res("SSH-01", Pass))
	new := report(90, "A", res("SSH-01", Pass))
	new.Meta.Hostname = "otherbox"
	out := RenderDiff(DiffReports(old, new), false)
	if !strings.Contains(out, "No check changed status.") || !strings.Contains(out, "different hosts") {
		t.Errorf("output:\n%s", out)
	}
}

func TestParseReportRoundTrip(t *testing.T) {
	results, meta := sampleReport(t)
	text, err := RenderJSON(results, meta)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseReport([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	pct, grade := Score(results)
	if r.Score != pct || r.Grade != grade || len(r.Results) != len(results) || r.Meta.Hostname != "testbox" {
		t.Errorf("parsed %+v", r.Meta)
	}
	if d := DiffReports(r, r); len(d.Changes) != 0 {
		t.Errorf("a report diffed with itself has changes: %+v", d.Changes)
	}
	if _, err := ParseReport([]byte(`{"score": 5}`)); err == nil {
		t.Error("a report without results should be rejected")
	}
	if _, err := ParseReport([]byte("not json")); err == nil {
		t.Error("invalid JSON should be rejected")
	}
}
