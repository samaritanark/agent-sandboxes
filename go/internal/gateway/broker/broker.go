// Package broker is the credential broker's decision core (design 5.9, the credential-brokering
// design): which request earns which credential, how it is attached, and what is refused. A
// request earns a credential only when it is bound for one of the binding's destinations and
// presents that binding's placeholder in the binding's place; a request to a bound destination
// without it, and any request carrying one of the session's placeholders anywhere else, is refused
// (the latter recorded as credential_misuse). Unmatched traffic is never relayed with a
// credential. Pure functions over the session's bindings; the ext_proc service (extproc.go)
// applies them, and the scrubber (scrub.go) takes reflected values back out of responses.
//
// Nothing here logs or returns a credential value: decisions carry the binding's reference and
// the header or parameter name only.
package broker

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Binding is one brokered credential of the session, with its value.
type Binding struct {
	Ref         string
	Hosts       []string // exact destinations
	Inject      string   // "bearer", "header:<name>", "query:<name>", "basic", or "mtls" (checked, removed)
	Placeholder string
	Prefix      string // what the guest's credential has before the placeholder (bearer only)
	Value       string // for "basic", "user:password" (the whole pair) or a password alone

	// limits (limits.go): 0 is the default rate and burst, and no quota
	RatePerMinute int
	Burst         int
	Quota         int // injections for the session's life
}

// Set is a session's bindings.
type Set struct {
	bindings []Binding
	limits   *limiter
}

var injectRE = regexp.MustCompile(`^(bearer|basic|mtls|header:[A-Za-z0-9-]{1,64}|query:[A-Za-z0-9_.-]{1,64})$`)

// placeholderRE finds a placeholder anywhere (sessionspec.PlaceholderPattern, unanchored).
var placeholderRE = regexp.MustCompile(`sbxph_[A-Za-z0-9_-]{43}`)

// hopByHop are the headers a client may not pass through the broker (RFC 9110 7.6.1 and the
// proxy ones); any header a Connection header names is removed too.
var hopByHop = []string{"connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate",
	"te", "trailer", "transfer-encoding", "upgrade"}

// NewSet checks the bindings: exact hosts, a known injection, a well-formed placeholder used once,
// a value.
func NewSet(bs []Binding) (*Set, error) {
	seen := map[string]bool{}
	for _, b := range bs {
		if !injectRE.MatchString(b.Inject) || !placeholderRE.MatchString(b.Placeholder) || len(b.Placeholder) != 49 ||
			seen[b.Placeholder] || b.Value == "" || len(b.Hosts) == 0 {
			return nil, fmt.Errorf("broker: binding %q is malformed", b.Ref)
		}
		if !prefixRE.MatchString(b.Prefix) || len(b.Prefix) > 2048 || (b.Prefix != "" && b.Inject != "bearer") {
			return nil, fmt.Errorf("broker: binding %q has a malformed placeholder prefix", b.Ref)
		}
		if strings.ContainsAny(b.Value, "\r\n\x00") {
			return nil, fmt.Errorf("broker: binding %q has a value no header can carry", b.Ref)
		}
		for _, v := range []int{b.RatePerMinute, b.Burst, b.Quota} {
			if v < 0 || v > MaxLimit {
				return nil, fmt.Errorf("broker: binding %q has a limit out of range", b.Ref)
			}
		}

		for _, h := range b.Hosts {
			if h == "" || strings.Contains(h, "*") || h != strings.ToLower(h) {
				return nil, fmt.Errorf("broker: binding %q has a non-exact destination %q", b.Ref, h)
			}
		}
		seen[b.Placeholder] = true
	}
	return &Set{bindings: append([]Binding(nil), bs...), limits: newLimiter(bs, time.Now)}, nil
}

// Header is one request header as Envoy presents it (lower-case name).
type Header struct{ Name, Value string }

// Request is what the broker sees of a request: the authority it is bound for (the gateway has
// already held it to the connection's name), its ":path" (with the query), and its headers.
type Request struct {
	Host    string
	Path    string
	Headers []Header
}

// Outcome is the broker's answer.
type Outcome struct {
	Refuse bool
	Event  string // "credential_misuse" or "credential_missing" when refused; "" otherwise
	Reason string // for the audit record: never a value
	Ref    string // the binding used or misused, if any

	SetHeaders    []Header // to overwrite (never append)
	RemoveHeaders []string // hop-by-hop and duplicates
	Path          string   // the new ":path" when a query parameter was injected ("" to keep it)
	Injected      bool
	// RawStream: the request upgrades to SPDY/3.1 or WebSocket toward a cluster's API (kubectl
	// exec, attach, port-forward), whose frames carry container I/O, never the request's
	// credential; its response headers are scrubbed, its stream is not
	RawStream bool

	TooMany bool // refused by a rate limit or quota (HTTP 429, not 403)
}

func refuse(event, ref, reason string) Outcome {
	return Outcome{Refuse: true, Event: event, Ref: ref, Reason: reason}
}

// errAmbiguous is a request the broker will not interpret (duplicate credentials, smuggling).
var errAmbiguous = errors.New("ambiguous")

// Decide answers one request.
func (s *Set) Decide(r Request) Outcome {
	host := strings.TrimSuffix(strings.ToLower(r.Host), ".")
	if h, port, ok := strings.Cut(host, ":"); ok && port == "443" {
		host = h
	}
	// smuggling and header injection guards: no control characters anywhere, one length framing
	if strings.ContainsAny(r.Path, "\r\n\x00") {
		return refuse("", "", "a control character in the path")
	}
	var lengths, codings int
	for _, h := range r.Headers {
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			return refuse("", "", "a control character in header "+h.Name)
		}
		switch h.Name {
		case "content-length":
			lengths++
		case "transfer-encoding":
			codings++
		}
	}
	if lengths > 1 || (lengths > 0 && codings > 0) {
		return refuse("", "", "conflicting message framing")
	}

	// which of the session's placeholders the request carries, and where
	found := map[string]bool{}
	note := func(v string) {
		for _, p := range placeholderRE.FindAllString(v, -1) {
			found[p] = true
		}
		if strings.Contains(v, "%") {
			if d, err := url.QueryUnescape(v); err == nil {
				for _, p := range placeholderRE.FindAllString(d, -1) {
					found[p] = true
				}
			}
		}
	}
	note(r.Path)
	for _, h := range r.Headers {
		note(h.Value)
		if h.Name == "authorization" {
			if rest, ok := cutFold(h.Value, "basic "); ok {
				if d, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest)); err == nil {
					note(string(d))
				}
			}
		}
	}

	var bound []Binding
	for _, b := range s.bindings {
		for _, h := range b.Hosts {
			if h == host {
				bound = append(bound, b)
				break
			}
		}
	}
	// a placeholder that belongs to no binding of this destination is misuse, whatever else
	for p := range found {
		mine := false
		for _, b := range bound {
			mine = mine || b.Placeholder == p
		}
		if !mine {
			ref := "unknown"
			for _, b := range s.bindings {
				if b.Placeholder == p {
					ref = b.Ref
				}
			}
			return refuse("credential_misuse", ref, "a placeholder sent toward a destination it is not bound to")
		}
	}
	if len(bound) == 0 {
		return Outcome{} // nothing brokered here; the request goes on as it is
	}

	// after an upgrade the broker sees raw frames: it can scrub WebSocket's (FrameScrubber), and
	// no other protocol's, so any other upgrade never carries an injected value (fail closed). A
	// cluster's API (a tier 3 gateway name) also takes SPDY/3.1, which kubectl exec, attach, and
	// port-forward use with API servers that predate WebSocket streaming: the API server never
	// echoes the request's credential into those streams, and an mtls binding sends none.
	for _, h := range r.Headers {
		v := strings.TrimSpace(h.Value)
		if h.Name == "upgrade" && !strings.EqualFold(v, "websocket") && !(strings.EqualFold(v, "SPDY/3.1") && allKube(bound)) {
			return refuse("refused", bound[0].Ref, "a protocol upgrade other than WebSocket on a brokered destination cannot be scrubbed")
		}
		// what follows an upgrade is not inspected, so on a cluster's API only the calls that stream
		// may ask for one: on any other the server ignores it and reads an ordinary request
		if p, _, _ := strings.Cut(r.Path, "?"); h.Name == "upgrade" && allKube(bound) && !kubeStreamRE.MatchString(p) {
			return refuse("refused", bound[0].Ref, "a protocol upgrade on a cluster API call that does not stream")
		}
	}
	out := Outcome{RemoveHeaders: removals(r.Headers)}
	for _, h := range r.Headers {
		if h.Name == "upgrade" && strings.EqualFold(strings.TrimSpace(h.Value), "SPDY/3.1") {
			out.RawStream = true // allowed above for clusters only
		}
		// kubectl 1.30+ streams exec, attach, and port-forward over WebSocket: to a cluster's API
		// it is relayed as SPDY is. Holding its frames in the broker cost the stream its end: an
		// API server closes right after its status and close frames, Envoy resets the stream,
		// and the frames still in the broker were lost (kubectl: "close 1006 (abnormal closure)").
		if h.Name == "upgrade" && strings.EqualFold(strings.TrimSpace(h.Value), "websocket") && allKube(bound) {
			out.RawStream = true
		}
	}
	for _, b := range bound {
		if !found[b.Placeholder] {
			// a bound destination without its placeholder: relayed as it is when it carries no
			// credential at all (a client's unauthenticated calls: health checks, telemetry), and
			// refused when it carries one of its own, which would otherwise reach the bound host bare
			if carriesCredential(b, r) {
				return refuse("credential_missing", b.Ref, "a request to a bound destination with a credential that is not its placeholder")
			}
			if b.Inject == "mtls" {
				// the gateway presents the client certificate on every request it forwards there,
				// so only a request with the placeholder goes on
				return refuse("credential_missing", b.Ref, "a request to a client-certificate cluster without its placeholder")
			}
			continue
		}
		set, path, err := inject(b, r)
		if err != nil {
			return refuse("credential_misuse", b.Ref, "the placeholder is not where the binding injects ("+err.Error()+")")
		}
		if b.Inject == "mtls" {
			// the credential is the client certificate the gateway presents upstream; the
			// placeholder only proves the request is the session's, and goes no further
			out.RemoveHeaders = append(out.RemoveHeaders, "authorization")
		}
		out.SetHeaders = append(out.SetHeaders, set...)
		if path != "" {
			out.Path = path
			r.Path = path
		}
		out.Ref = b.Ref
		out.Injected = true
	}
	if out.Injected {
		// a credential of the client's own beside the placeholder does not go with it (cookies do:
		// the services' own set them)
		for _, h := range r.Headers {
			if h.Name != "cookie" && slices.Contains(credentialHeaders, h.Name) && !slices.Contains(out.RemoveHeaders, h.Name) {
				out.RemoveHeaders = append(out.RemoveHeaders, h.Name)
			}
		}
		var refs []string // each credential once, however many of its bindings apply
		for _, b := range bound {
			if !slices.Contains(refs, b.Ref) {
				refs = append(refs, b.Ref)
			}
		}
		if ev, ref := s.limits.spend(refs); ev != "" {
			o := refuse(ev, ref, "the credential's "+map[bool]string{true: "quota", false: "rate limit"}[ev == "credential_quota_exhausted"]+" is spent")
			o.TooMany = true
			return o
		}
	}
	// a header the broker sets is overwritten, never removed (a Connection header may name it)
	var keep []string
	for _, n := range out.RemoveHeaders {
		setting := false
		for _, h := range out.SetHeaders {
			setting = setting || h.Name == n
		}
		if !setting {
			keep = append(keep, n)
		}
	}
	out.RemoveHeaders = keep
	return out
}

// kubeStreamRE matches the cluster API calls that stream over an upgraded connection.
var kubeStreamRE = regexp.MustCompile(`^/api/v1/namespaces/[^/]+/pods/[^/]+/(exec|attach|portforward)$`)

// kubeDomain is the domain of tier 3 clusters' gateway names (sessionspec.KubeGatewayDomain).
const kubeDomain = ".gw.sandbox.internal"

// allKube is whether every binding is for a cluster's gateway name alone.
func allKube(bs []Binding) bool {
	for _, b := range bs {
		if len(b.Hosts) != 1 || !strings.HasSuffix(b.Hosts[0], kubeDomain) {
			return false
		}
	}
	return true
}

// credentialHeaders are the request headers that carry a client's credential.
var credentialHeaders = []string{"authorization", "proxy-authorization", "x-api-key", "api-key", "cookie"}

// carriesCredential is whether r holds a credential where b would inject one or in any header that
// carries one: then a request without b's placeholder is the client using a credential of its own.
func carriesCredential(b Binding, r Request) bool {
	names := credentialHeaders
	if h, ok := strings.CutPrefix(b.Inject, "header:"); ok {
		names = append(append([]string(nil), names...), strings.ToLower(h))
	}
	for _, h := range r.Headers {
		if slices.Contains(names, h.Name) {
			return true
		}
	}
	if q, ok := strings.CutPrefix(b.Inject, "query:"); ok {
		if _, rawq, cut := strings.Cut(r.Path, "?"); cut {
			if v, err := url.ParseQuery(rawq); err == nil && v.Has(q) {
				return true
			}
		}
	}
	return false
}

// removals are the hop-by-hop headers a request carries and those its Connection header names.
func removals(hs []Header) []string {
	var out []string
	add := func(n string) {
		for _, o := range out {
			if o == n {
				return
			}
		}
		out = append(out, n)
	}
	upgrade := false
	for _, h := range hs {
		upgrade = upgrade || h.Name == "upgrade"
	}
	for _, h := range hs {
		for _, hb := range hopByHop {
			// Envoy frames the request with transfer-encoding and te, and recognizes an upgrade
			// by upgrade and connection together
			if h.Name == hb && hb != "transfer-encoding" && hb != "te" && hb != "upgrade" && (hb != "connection" || !upgrade) {
				add(hb)
			}
		}
		if h.Name == "connection" {
			for _, n := range strings.Split(h.Value, ",") {
				n = strings.ToLower(strings.TrimSpace(n))
				// Envoy needs these to frame and upgrade the request; never let them name the credential
				if n != "" && n != "upgrade" && n != "keep-alive" && n != "close" {
					add(n)
				}
			}
		}
	}
	return out
}

func cutFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return "", false
}

// inject places b's value where b's placeholder is: the request must carry the placeholder exactly
// where the binding injects, once.
func inject(b Binding, r Request) ([]Header, string, error) {
	values := func(name string) []string {
		var vs []string
		for _, h := range r.Headers {
			if h.Name == name {
				vs = append(vs, h.Value)
			}
		}
		return vs
	}
	switch {
	case b.Inject == "mtls":
		vs := values("authorization")
		if len(vs) != 1 {
			return nil, "", errAmbiguous
		}
		if rest, ok := cutFold(vs[0], "bearer "); !ok || strings.TrimSpace(rest) != b.Placeholder {
			return nil, "", errors.New("not a bearer placeholder")
		}
		return nil, "", nil
	case b.Inject == "bearer":
		vs := values("authorization")
		if len(vs) != 1 {
			return nil, "", errAmbiguous
		}
		if rest, ok := cutFold(vs[0], "bearer "); !ok || strings.TrimSpace(rest) != b.Prefix+b.Placeholder {
			return nil, "", errors.New("not a bearer placeholder")
		}
		return []Header{{"authorization", "Bearer " + b.Value}}, "", nil
	case b.Inject == "basic":
		vs := values("authorization")
		if len(vs) != 1 {
			return nil, "", errAmbiguous
		}
		rest, ok := cutFold(vs[0], "basic ")
		d, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
		user, pass, colon := strings.Cut(string(d), ":")
		if !ok || err != nil || !colon || pass != b.Placeholder {
			return nil, "", errors.New("not a basic-auth placeholder")
		}
		pair := b.Value
		if !strings.Contains(pair, ":") {
			pair = user + ":" + b.Value
		}
		return []Header{{"authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(pair))}}, "", nil
	case strings.HasPrefix(b.Inject, "header:"):
		name := strings.ToLower(strings.TrimPrefix(b.Inject, "header:"))
		vs := values(name)
		if len(vs) != 1 || strings.TrimSpace(vs[0]) != b.Placeholder {
			return nil, "", errors.New("not a header placeholder")
		}
		return []Header{{name, b.Value}}, "", nil
	case strings.HasPrefix(b.Inject, "query:"):
		name := strings.TrimPrefix(b.Inject, "query:")
		p, q, _ := strings.Cut(r.Path, "?")
		parts := strings.Split(q, "&")
		hits := 0
		for i, kv := range parts {
			k, v, _ := strings.Cut(kv, "=")
			dk, err1 := url.QueryUnescape(k)
			dv, err2 := url.QueryUnescape(v)
			if err1 == nil && err2 == nil && dk == name && dv == b.Placeholder {
				parts[i] = k + "=" + url.QueryEscape(b.Value)
				hits++
			}
		}
		if hits != 1 {
			return nil, "", errors.New("not a query placeholder")
		}
		return nil, p + "?" + strings.Join(parts, "&"), nil
	}
	return nil, "", errors.New("unknown injection")
}

// Reflections are the forms of a session's values the scrubber takes out of responses, each with
// the placeholder that replaces it: the value, its URL encodings, its base64 forms, and for basic
// auth the encoded pair. A form shorter than 8 bytes is left out (it would match ordinary text).
func (s *Set) Reflections() []Replacement {
	var out []Replacement
	seen := map[string]bool{}
	add := func(v, ph string) {
		if len(v) >= 8 && !seen[v] {
			seen[v] = true
			out = append(out, Replacement{From: []byte(v), To: []byte(ph)})
		}
	}
	for _, b := range s.bindings {
		forms := []string{b.Value, url.QueryEscape(b.Value), url.PathEscape(b.Value),
			base64.StdEncoding.EncodeToString([]byte(b.Value)), base64.RawStdEncoding.EncodeToString([]byte(b.Value)),
			base64.URLEncoding.EncodeToString([]byte(b.Value)), base64.RawURLEncoding.EncodeToString([]byte(b.Value))}
		j, _ := json.Marshal(b.Value) // as a JSON string, and with "/" escaped as some encoders do
		js := strings.Trim(string(j), `"`)
		forms = append(forms, js, strings.ReplaceAll(js, "/", `\/`), hex.EncodeToString([]byte(b.Value)), strings.ToUpper(hex.EncodeToString([]byte(b.Value))))
		forms = append(forms, insideBase64(b.Value)...)
		for _, f := range forms {
			add(f, b.Placeholder)
		}
		if b.Inject == "basic" && strings.Contains(b.Value, ":") {
			add(base64.StdEncoding.EncodeToString([]byte(b.Value)), b.Placeholder)
		}
	}
	return out
}

// insideBase64 is how v reads inside the base64 of a longer text (an Authorization header or a
// "user:password" echoed encoded): the characters that depend on v alone, at each of the three
// places v can begin in a group. A short value gives none: too little of it is certain.
func insideBase64(v string) []string {
	if len(v) < 12 {
		return nil
	}
	var out []string
	for pad, drop := range []int{0, 2, 3} {
		n := (pad + len(v)) * 8 / 6 // whole characters before what follows v has a part
		for _, e := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			out = append(out, e.EncodeToString(append(make([]byte, pad), v...))[drop:n])
		}
	}
	return out
}

var prefixRE = regexp.MustCompile(`^[A-Za-z0-9._-]*$`) // and at most 2048 bytes
