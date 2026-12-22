package cli

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/samaritanark/agent-sandboxes/go/internal/deviation"
	"github.com/samaritanark/agent-sandboxes/go/internal/jqjson"
)

// sessionLabel is the name list shows for the session record at sj whose recorded name is name
// (deviation.SessionLabels): a session over more than one repository that kept the default name
// "multi/<agent>" is named after its history repository, or else its first, with the count of the
// others. Any other name, a name given with --name included, is shown as recorded.
func sessionLabel(sj, name string) string {
	if !deviation.Fixed(deviation.SessionLabels) {
		return name
	}
	rec, ok := sessionRecord(sj)
	if !ok {
		return name
	}
	agent := jqRawField(rec, "agent", "")
	if agent == "" || name != "multi/"+agent {
		return name
	}
	repos, historyRepo, _ := recordRepos(rec)
	if len(repos) < 2 {
		return name
	}
	lead := repos[0]
	if historyRepo != "" {
		lead = historyRepo
	}
	return fmt.Sprintf("%s+%d/%s", path.Base(lead), len(repos)-1, agent)
}

// recordRepos is a session record's repositories and its history repository ("" for the whole set).
func recordRepos(rec jqjson.Value) (repos []string, historyRepo string, ok bool) {
	for _, r := range jqLines(rec.Get("repos")) {
		if r != "" {
			repos = append(repos, r)
		}
	}
	return repos, recordHistoryRepo(rec, repos), true
}

// cmdStatus is `sandbox status <SESSION_ID>` (deviation.SessionLabels): one session's state,
// repositories, allowlist size, and the domains `sandbox allow` added. The host answers `sandbox status` without an ID itself; before
// the deviation the in-VM CLI had no status command.
func cmdStatus(c *cmdCtx, args []string) {
	if !deviation.Fixed(deviation.SessionLabels) {
		c.die("'status' is not yet available in the Go port of the sandbox CLI.")
	}
	sid := c.sessionIDArg("status", args, "Usage: sandbox status [SESSION_ID]")
	if len(args) > 1 {
		c.die("Usage: sandbox status [SESSION_ID]")
	}
	dir := filepath.Join(c.env.LogsDir, sid)
	if !isDir(dir) {
		c.die("Session not found: %s (looked in %s)", sid, dir)
	}
	sj := filepath.Join(dir, "session.json")
	c.recordEnded(sid)
	rec, ok := sessionRecord(sj)
	if !ok {
		c.die("Session %s has no readable session.json (in %s)", sid, dir)
	}
	field := func(k string) string { return jqRawField(rec, k, "") }
	state := "ended " + field("end_time")
	if field("end_time") == "" {
		state = c.liveState(sid)
	}
	if r := field("end_reason"); r != "" && field("end_time") != "" {
		if d := field("end_detail"); d != "" {
			r += ": " + d
		}
		state += " (" + r + ")"
	}
	kind := "tier " + field("tier")
	if rt := field("runtime"); rt != "" {
		kind += ", " + rt
	}
	c.out("Session:  %s", sid)
	c.out("Name:     %s", sessionLabel(sj, field("name")))
	c.out("Agent:    %s (%s)", field("agent"), kind)
	c.out("State:    %s", state)
	c.out("Started:  %s", field("start_time"))
	if p := field("profile"); p != "" {
		c.out("Profile:  %s", p)
	}
	repos, historyRepo, _ := recordRepos(rec)
	c.out("Repos:    %d", len(repos))
	for _, r := range repos {
		if r == historyRepo {
			c.out("  %s  (history, --history-repo)", r)
		} else {
			c.out("  %s", r)
		}
	}
	c.out("Allowlist: %d domains", len(jqLines(rec.Get("allowed_domains"))))
	var added []string
	if ev := rec.Get("events"); ev.Kind == jqjson.Array {
		for _, e := range ev.Arr {
			if e.Kind == jqjson.Object && jqRawField(e, "type", "") == "allowlist-extended" {
				added = append(added, jqRawField(e, "time", "?")+"  "+
					strings.ReplaceAll(strings.TrimPrefix(jqRawField(e, "message", ""), "Added domains: "), ",", ", "))
			}
		}
	}
	if len(added) == 0 {
		c.out("Added with 'sandbox allow': none (sandbox allow %s <domain>)", sid)
		return
	}
	c.out("Added with 'sandbox allow':")
	for _, a := range added {
		c.out("  %s", a)
	}
}

// liveState is sandboxd's state for a session without an end time, in list's words: "unknown"
// when sandboxd cannot be asked, "not running" when it does not know the session.
func (c *cmdCtx) liveState(sid string) string {
	s := c.env.Launch.Sessions
	if s == nil {
		return "unknown (could not reach sandboxd)"
	}
	live, err := s.List()
	if err != nil {
		return "unknown (could not reach sandboxd)"
	}
	for _, l := range live {
		if l.ID == sid {
			if p, ok := phases[l.State]; ok {
				return p
			}
			return "Unknown"
		}
	}
	return "not running (no end recorded)"
}
