// Package normalise maps source-specific log documents onto one field
// vocabulary, mirroring alertsmith/events.py.
//
// The duplication across two languages is deliberate and worth stating. The Go
// service sits on the hot path where volume and latency matter; the Python
// implementation sits where the detection content and evaluation live. Keeping
// both means the contract between them has to be written down — it is, in
// testdata/contract.json, which both test suites read — rather than implied.
package normalise

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Source identifies a log producer.
type Source string

const (
	WorkspaceAudit Source = "workspace-audit"
	CloudAudit     Source = "cloud-audit-logs"
	FalconEDR      Source = "falcon-edr"
	Suricata       Source = "suricata"
	GCPSCC         Source = "gcp-scc"
)

// Event is the normalised form. Fields uses dotted paths so Sigma rules match
// without re-flattening on every evaluation.
type Event struct {
	ID        string         `json:"id"`
	Source    Source         `json:"source"`
	Timestamp string         `json:"timestamp"`
	Category  string         `json:"category"`
	Fields    map[string]any `json:"fields"`
	Raw       map[string]any `json:"raw"`
}

// ErrUnsupportedSource is returned for a source with no parser.
type ErrUnsupportedSource struct{ Source Source }

func (e *ErrUnsupportedSource) Error() string {
	return fmt.Sprintf("no parser registered for source %q", e.Source)
}

// ParseError names the document and the reason, so a rejected document can be
// found again in the batch it arrived in.
type ParseError struct {
	Index  int
	Reason string
}

func (e *ParseError) Error() string { return fmt.Sprintf("doc[%d]: %s", e.Index, e.Reason) }

type parser func(map[string]any) (*Event, error)

var parsers = map[Source]parser{
	WorkspaceAudit: parseWorkspace,
	CloudAudit:     parseCloudAudit,
	FalconEDR:      parseEDR,
	Suricata:       parseSuricata,
	GCPSCC:         parseSCC,
}

// RegisteredSources lists what this build can ingest.
func RegisteredSources() []Source {
	out := make([]Source, 0, len(parsers))
	for s := range parsers {
		out = append(out, s)
	}
	return out
}

// Supports reports whether a parser exists for the source.
//
// Checked before parsing rather than inferred from the results afterwards: an
// empty batch to an unknown source produces no documents and therefore no parse
// errors, so a misconfigured producer would otherwise get 200 forever and never
// find out its source name is wrong.
func Supports(src Source) bool {
	_, ok := parsers[src]
	return ok
}

// One normalises a single document.
func One(src Source, doc map[string]any) (*Event, error) {
	p, ok := parsers[src]
	if !ok {
		return nil, &ErrUnsupportedSource{Source: src}
	}
	return p(doc)
}

// Batch normalises many. A malformed document is collected rather than
// returned as a fatal error: an ingest path that dies on one bad event drops
// everything behind it, and during an incident that is when bad events appear.
func Batch(src Source, docs []map[string]any) ([]*Event, []error) {
	events := make([]*Event, 0, len(docs))
	var errs []error
	for i, doc := range docs {
		ev, err := One(src, doc)
		if err != nil {
			errs = append(errs, &ParseError{Index: i, Reason: err.Error()})
			continue
		}
		events = append(events, ev)
	}
	return events, errs
}

// --- helpers ----------------------------------------------------------------

func str(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%g", t)
	default:
		return fmt.Sprintf("%v", t)
	}
}

func mapAt(doc map[string]any, key string) map[string]any {
	if m, ok := doc[key].(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func timestamp(v any) string {
	switch t := v.(type) {
	case string:
		if t != "" {
			return t
		}
	case float64:
		return time.Unix(int64(t), 0).UTC().Format(time.RFC3339)
	}
	return time.Now().UTC().Format(time.RFC3339)
}

func require(doc map[string]any, keys ...string) error {
	var missing []string
	for _, k := range keys {
		if _, ok := doc[k]; !ok {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required field(s): %s", strings.Join(missing, ", "))
	}
	return nil
}

func basename(path string) string {
	if path == "" {
		return ""
	}
	p := strings.ReplaceAll(path, `\`, "/")
	p = strings.TrimRight(p, "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func localPart(email string) string {
	if i := strings.Index(email, "@"); i >= 0 {
		return email[:i]
	}
	return email
}

// --- parsers ----------------------------------------------------------------

func parseWorkspace(doc map[string]any) (*Event, error) {
	if err := require(doc, "id", "actor"); err != nil {
		return nil, err
	}
	id := mapAt(doc, "id")
	actor := mapAt(doc, "actor")
	email := str(actor["email"])

	var ev map[string]any
	if events, ok := doc["events"].([]any); ok && len(events) > 0 {
		ev, _ = events[0].(map[string]any)
	}
	if ev == nil {
		ev = map[string]any{}
	}

	params := map[string]any{}
	if raw, ok := ev["parameters"].([]any); ok {
		for _, p := range raw {
			if pm, ok := p.(map[string]any); ok {
				params[str(pm["name"])] = pm["value"]
			}
		}
	}

	fields := map[string]any{
		"user.name":             localPart(email),
		"user.email":            email,
		"event.action":          str(ev["name"]),
		"event.provider":        str(ev["type"]),
		"source.ip":             str(actor["callerIp"]),
		"user_agent.original":   str(params["user_agent"]),
		"source.geo.name":       str(params["login_challenge_geo"]),
		"workspace.application": str(doc["applicationName"]),
	}
	// Detector-computed parameters pass through under their own names so a rule
	// can key on one without a parser change.
	for k, v := range params {
		if _, exists := fields[k]; !exists {
			fields[k] = v
		}
	}

	return &Event{
		ID:        str(id["uniqueQualifier"]),
		Source:    WorkspaceAudit,
		Timestamp: timestamp(id["time"]),
		Category:  "iam",
		Fields:    fields,
		Raw:       doc,
	}, nil
}

func parseCloudAudit(doc map[string]any) (*Event, error) {
	if err := require(doc, "protoPayload"); err != nil {
		return nil, err
	}
	payload := mapAt(doc, "protoPayload")
	auth := mapAt(payload, "authenticationInfo")
	principal := str(auth["principalEmail"])
	resource := mapAt(doc, "resource")
	labels := mapAt(resource, "labels")

	return &Event{
		ID:        str(doc["insertId"]),
		Source:    CloudAudit,
		Timestamp: timestamp(doc["timestamp"]),
		Category:  "cloud",
		Fields: map[string]any{
			"user.name":      localPart(principal),
			"user.email":     principal,
			"event.action":   str(payload["methodName"]),
			"event.provider": str(payload["serviceName"]),
			"cloud.resource": str(payload["resourceName"]),
			"source.ip":      str(mapAt(payload, "requestMetadata")["callerIp"]),
			"cloud.project":  str(labels["project_id"]),
		},
		Raw: doc,
	}, nil
}

func parseEDR(doc map[string]any) (*Event, error) {
	if err := require(doc, "event_id", "hostname"); err != nil {
		return nil, err
	}
	image := str(doc["image_file_name"])
	return &Event{
		ID:        str(doc["event_id"]),
		Source:    FalconEDR,
		Timestamp: timestamp(doc["timestamp"]),
		Category:  "process",
		Fields: map[string]any{
			"host.name":             str(doc["hostname"]),
			"user.name":             str(doc["user_name"]),
			"process.executable":    image,
			"process.name":          basename(image),
			"process.pid":           doc["process_id"],
			"process.parent.name":   basename(str(doc["parent_image_file_name"])),
			"process.command_line":  str(doc["command_line"]),
			"process.target":        str(doc["target_process"]),
			"file.signature.status": str(doc["signature_status"]),
			"process.hash.sha256":   str(doc["sha256"]),
		},
		Raw: doc,
	}, nil
}

func parseSuricata(doc map[string]any) (*Event, error) {
	if err := require(doc, "flow_id"); err != nil {
		return nil, err
	}
	alert := mapAt(doc, "alert")
	return &Event{
		ID:        str(doc["flow_id"]),
		Source:    Suricata,
		Timestamp: timestamp(doc["timestamp"]),
		Category:  "network",
		Fields: map[string]any{
			"source.ip":        str(doc["src_ip"]),
			"destination.ip":   str(doc["dest_ip"]),
			"destination.port": doc["dest_port"],
			"network.protocol": strings.ToLower(str(doc["proto"])),
			"rule.name":        str(alert["signature"]),
			"rule.category":    str(alert["category"]),
			"tls.server_name":  str(mapAt(doc, "tls")["sni"]),
			"http.user_agent":  str(mapAt(doc, "http")["http_user_agent"]),
			"network.attempts": mapAt(doc, "flow")["pkts_toserver"],
		},
		Raw: doc,
	}, nil
}

func parseSCC(doc map[string]any) (*Event, error) {
	if err := require(doc, "finding"); err != nil {
		return nil, err
	}
	finding := mapAt(doc, "finding")
	props := mapAt(finding, "sourceProperties")
	name := str(finding["name"])
	resource := str(finding["resourceName"])

	return &Event{
		ID:        name[strings.LastIndex(name, "/")+1:],
		Source:    GCPSCC,
		Timestamp: timestamp(finding["eventTime"]),
		Category:  "posture",
		Fields: map[string]any{
			"host.name":              resource[strings.LastIndex(resource, "/")+1:],
			"rule.name":              str(finding["category"]),
			"event.severity":         str(finding["severity"]),
			"cloud.resource":         resource,
			"network.bytes_out":      props["bytesOut"],
			"network.bytes_baseline": props["baselineBytes"],
		},
		Raw: doc,
	}, nil
}
