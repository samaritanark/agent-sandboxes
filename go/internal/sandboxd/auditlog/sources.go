package auditlog

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
)

// Flow turns one line of a gateway's connection log (envoyconf's access log format) into a flow
// record, or a request record for a request on an intercepted connection. Only the fields the design allows are kept: time, SNI or dependency, decision, upstream
// address, bytes, and duration.
func Flow(line []byte) (typ string, rec map[string]any, ok bool) {
	var in map[string]any
	if json.Unmarshal(line, &in) != nil {
		return "", nil, false
	}
	rec = map[string]any{}
	// logged as it begins: what is known then, under a type of its own ("flow" and "request" are the
	// finished ones, with their bytes and status)
	switch log, _ := in["log"].(string); log {
	case "TcpUpstreamConnected", "TcpConnectionStart", "DownstreamStart":
		for _, k := range []string{"start", "sni", "destination", "port", "upstream", "dependency", "authority", "method"} {
			if v, ok := in[k]; ok && v != nil && v != "-" {
				rec[k] = v
			}
		}
		if p, ok := in["path"].(string); ok {
			rec["path"], _, _ = strings.Cut(p, "?")
		}
		clip(rec)
		if in["intercepted"] == true {
			return "request_start", rec, true
		}
		return "flow_start", rec, true
	}
	if in["intercepted"] == true {
		// one request on an intercepted connection: what was asked and how the L7 rules decided;
		// never a header, body, or query string
		for _, k := range []string{"start", "sni", "port", "authority", "method", "status", "rule", "upstream", "sent", "received", "duration_ms"} {
			if v, ok := in[k]; ok && v != nil && v != "-" {
				rec[k] = v
			}
		}
		if p, ok := in["path"].(string); ok {
			rec["path"], _, _ = strings.Cut(p, "?")
		}
		rule, _ := in["rule"].(string)
		method, _ := in["method"].(string)
		switch {
		case method == "" || method == "-":
			rec["decision"] = "no_request" // the connection closed before a request
		case strings.HasPrefix(rule, "allow:") || rule == "default:forward":
			rec["decision"] = "allowed"
		default:
			rec["decision"] = "refused"
		}
		if f, _ := in["flags"].(string); f != "" && f != "-" {
			rec["flags"] = f
		}
		clip(rec)
		return "request", rec, true
	}
	// destination: a connection to an allowlisted IP address (the gateway's direct listener)
	for _, k := range []string{"start", "sni", "destination", "port", "upstream", "sent", "received", "duration_ms", "dependency"} {
		if v, ok := in[k]; ok && v != nil && v != "-" {
			rec[k] = v
		}
	}
	switch {
	case in["refused"] == true:
		rec["decision"] = "refused"
	case in["dependency"] != nil:
		rec["decision"] = "dependency"
	default:
		rec["decision"] = "allowed"
		if f, _ := in["flags"].(string); f != "" && f != "-" {
			rec["flags"] = f // an upstream failure, for example
		}
	}
	clip(rec)
	return "flow", rec, true
}

// brokerTypes are the broker's event types (the broker package's Event).
var brokerTypes = map[string]bool{"credential_injected": true, "credential_missing": true, "credential_misuse": true,
	"credential_reflection": true, "credential_rate_limited": true, "credential_quota_exhausted": true, "refused": true}

// BrokerEvent turns one line of a gateway's broker log into an event record: the type, the
// binding's reference, and the request's host, method, and path (never a value, a placeholder, or
// a query string).
func BrokerEvent(line []byte) (typ string, rec map[string]any, ok bool) {
	var in map[string]any
	if json.Unmarshal(line, &in) != nil {
		return "", nil, false
	}
	typ, _ = in["type"].(string)
	if !brokerTypes[typ] {
		return "", nil, false
	}
	rec = map[string]any{}
	for _, k := range []string{"ref", "host", "method", "reason"} {
		if v, ok := in[k].(string); ok && v != "" {
			rec[k] = v
		}
	}
	if p, ok := in["path"].(string); ok {
		rec["path"], _, _ = strings.Cut(p, "?")
	}
	clip(rec)
	if typ == "refused" {
		typ = "broker_refused"
	}
	return typ, rec, true
}

// DNSRefusal turns one line of a gateway's dns.log (resolver.Refusal) into a dns_refused record: a
// name that was looked up and refused, or a count of such lookups.
func DNSRefusal(line []byte) (typ string, rec map[string]any, ok bool) {
	var in map[string]any
	if json.Unmarshal(line, &in) != nil {
		return "", nil, false
	}
	rec = map[string]any{"decision": "refused"}
	for _, k := range []string{"start", "name", "qtype", "src", "reason"} {
		if v, ok := in[k].(string); ok && v != "" {
			rec[k] = v
		}
	}
	for _, k := range []string{"repeated", "unlisted"} {
		if v, ok := in[k].(float64); ok && v > 0 {
			rec[k] = v
		}
	}
	if rec["name"] == nil && rec["reason"] == nil {
		return "", nil, false
	}
	clip(rec)
	return "dns_refused", rec, true
}

// Tail copies new lines of a gateway connection log, from byte offset off, into flows; it returns
// the offset after the last complete line, for the next call.
func Tail(path string, off int64, flows *File) (int64, error) {
	return TailWith(path, off, flows, Flow)
}

// TailWith copies new lines of a gateway log into a session file, each made a record by parse.
func TailWith(path string, off int64, flows *File, parse func([]byte) (string, map[string]any, bool)) (int64, error) {
	r, err := os.Open(path)
	if os.IsNotExist(err) {
		return off, nil
	}
	if err != nil {
		return off, err
	}
	defer r.Close()
	if _, err := r.Seek(off, io.SeekStart); err != nil {
		return off, err
	}
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return off, nil // a partial line waits for the next call
		}
		if typ, rec, ok := parse(line); ok {
			if err := flows.Append(typ, rec); err != nil {
				return off, err // this line is tried again at the next call
			}
		}
		off += int64(len(line))
	}
}

// kmsgRE is a kernel log record of a gateway namespace's drop: "sbx <session> <what> IN=... SRC=...".
var kmsgRE = regexp.MustCompile(`sbx ([a-z0-9][a-z0-9-]{2,62}) (drop|forward|spoof|weakhost|blocked) (.*)$`)

// Drop parses a kernel log line into a session and a link-drop record (a bypass attempt): what
// rule dropped it and the packet's addresses, protocol, and ports, never its payload.
func Drop(line string) (session string, rec map[string]any, ok bool) {
	m := kmsgRE.FindStringSubmatch(line)
	if m == nil {
		return "", nil, false
	}
	rec = map[string]any{"rule": m[2]}
	for _, f := range strings.Fields(m[3]) {
		k, v, found := strings.Cut(f, "=")
		if !found {
			continue
		}
		switch k {
		case "SRC", "DST", "PROTO", "SPT", "DPT", "IN", "OUT":
			if v != "" {
				rec[strings.ToLower(k)] = v
			}
		}
	}
	return m[1], rec, true
}
