package broker

// The workload half of a cluster's deny-list (design 5.9.5; the rest is method and path rules,
// package kubeapi): a write to a cluster's API that asks for a workload reaching the node is
// refused, whatever the identity's role allows. The broker buffers the body of every POST, PUT,
// and PATCH to a cluster and looks, anywhere in it, for what lets a container out of its sandbox
// on the node: a privileged container, a hostPath volume, and the host's network, PID, or IPC
// namespace. That covers pods, every workload controller's pod template, custom resources that
// embed one, and JSON patches that set those fields. Bodies it cannot read (YAML that is not
// JSON, protobuf) are refused rather than passed.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// hostFlags are the pod spec fields that put a container in a node namespace.
var hostFlags = map[string]bool{"hostNetwork": true, "hostPID": true, "hostIPC": true}

// riskyWorkload is why a write's body may not go to the cluster, or "".
func riskyWorkload(contentType string, body []byte) string {
	if len(body) == 0 {
		return ""
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	switch ct {
	case "", "application/json", "application/merge-patch+json", "application/strategic-merge-patch+json",
		"application/json-patch+json", "application/apply-patch+yaml":
	default:
		return "a " + ct + " body to a cluster, which the sandbox does not inspect (send JSON)"
	}
	v, err := readJSON(body)
	if err != nil {
		return "a body to a cluster that " + err.Error() + ", which the sandbox does not inspect"
	}
	if ops, ok := v.([]any); ok { // only a JSON patch is a list, whatever the last of several content types says
		for _, o := range ops {
			if why := riskyPatchOp(o); why != "" {
				return why
			}
		}
	}
	return riskyValue(v)
}

// readJSON reads one JSON value strictly, so that the API server cannot read the body otherwise
// than this does: nothing after the value (YAML that begins with a quoted key is a JSON string and
// more), and no key twice in an object (which of the two counts, or both, differs by decoder).
func readJSON(body []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	notJSON := errors.New("is not JSON")
	var value func(depth int) (any, error)
	value = func(depth int) (any, error) {
		t, err := dec.Token()
		if err != nil || depth > 500 {
			return nil, notJSON
		}
		switch t {
		case json.Delim('{'):
			m := map[string]any{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return nil, notJSON
				}
				name, _ := k.(string)
				if _, twice := m[name]; twice {
					return nil, errors.New("has a key twice in one object")
				}
				if m[name], err = value(depth + 1); err != nil {
					return nil, err
				}
			}
			_, err := dec.Token()
			return m, orErr(err, notJSON)
		case json.Delim('['):
			l := []any{}
			for dec.More() {
				v, err := value(depth + 1)
				if err != nil {
					return nil, err
				}
				l = append(l, v)
			}
			_, err := dec.Token()
			return l, orErr(err, notJSON)
		}
		return t, nil
	}
	v, err := value(0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("has more after its JSON value")
	}
	return v, nil
}

func orErr(err, as error) error {
	if err != nil {
		return as
	}
	return nil
}

// riskyField is why a field set to a value may not go to the cluster, or "". Names are compared
// without case: a decoder that takes any case would.
func riskyField(k string, val any) string {
	switch {
	case strings.EqualFold(k, "privileged") && val == true:
		return "a privileged container"
	case strings.EqualFold(k, "hostPath"):
		if _, ok := val.(map[string]any); ok {
			return "a hostPath volume"
		}
	}
	for f := range hostFlags {
		if strings.EqualFold(k, f) && val == true {
			return "a workload in the node's " + strings.TrimPrefix(strings.ToLower(f), "host") + " namespace (" + f + ")"
		}
	}
	return ""
}

// riskyValue walks a JSON value for the node-reaching fields.
func riskyValue(v any) string {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if why := riskyField(k, val); why != "" {
				return why
			}
			if why := riskyValue(val); why != "" {
				return why
			}
		}
	case []any:
		for _, e := range x {
			if why := riskyValue(e); why != "" {
				return why
			}
		}
	}
	return ""
}

// riskyPatchOp is a JSON Patch operation that sets a node-reaching field by its path. One that
// takes its value from elsewhere in the object (copy, move) counts as setting it.
func riskyPatchOp(o any) string {
	op, ok := o.(map[string]any)
	if !ok {
		return "a JSON patch that is not a list of operations"
	}
	kind, _ := op["op"].(string)
	if kind == "remove" || kind == "test" {
		return ""
	}
	path, _ := op["path"].(string)
	segs := strings.Split(path, "/")
	for i, s := range segs {
		segs[i] = strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
		if strings.EqualFold(segs[i], "hostPath") {
			return "a hostPath volume"
		}
	}
	val := op["value"]
	if kind != "add" && kind != "replace" {
		val = true
	}
	return riskyField(segs[len(segs)-1], val)
}
