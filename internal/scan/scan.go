package scan

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/fecailabs/taint/internal/httpx"
	"github.com/fecailabs/taint/internal/payload"
)

type Finding struct {
	URL        string `json:"url"`
	Sink       string `json:"sink"`
	Gadget     string `json:"gadget"`
	Payload    string `json:"payload"`
	Detail     string `json:"detail"`
	Confidence string `json:"confidence"`
}

type Options struct {
	Status      int
	Sink        string
	Body        string
	Aggressive  bool
	Concurrency int
}

func pollute(client *httpx.Client, options Options, sink, protoBody string) (*httpx.Response, error) {
	body := protoBody
	if options.Body != "" {
		if merged, ok := mergeProto(options.Body, protoBody); ok {
			body = merged
		}
	}
	return client.PostJSON(sink, body)
}

func mergeProto(template, protoBody string) (string, bool) {
	var base map[string]interface{}
	var inject map[string]interface{}
	if json.Unmarshal([]byte(template), &base) != nil {
		return "", false
	}
	if json.Unmarshal([]byte(protoBody), &inject) != nil {
		return "", false
	}
	for key, value := range inject {
		base[key] = value
	}
	encoded, err := json.Marshal(base)
	if err != nil {
		return "", false
	}
	return string(encoded), true
}

const warning = " (a positive means Object.prototype was polluted on the live target and persists until the process restarts)"

func Run(client *httpx.Client, targets []string, options Options) []Finding {
	concurrency := options.Concurrency
	if concurrency < 1 {
		concurrency = 1
	}
	semaphore := make(chan struct{}, concurrency)
	var mutex sync.Mutex
	var findings []Finding
	var waitGroup sync.WaitGroup

	for _, target := range targets {
		waitGroup.Add(1)
		semaphore <- struct{}{}
		go func(url string) {
			defer waitGroup.Done()
			defer func() { <-semaphore }()
			if finding, ok := inspect(client, options, url); ok {
				mutex.Lock()
				findings = append(findings, finding)
				mutex.Unlock()
			}
		}(target)
	}
	waitGroup.Wait()

	sort.Slice(findings, func(a, b int) bool { return findings[a].URL < findings[b].URL })
	return findings
}

func inspect(client *httpx.Client, options Options, target string) (Finding, bool) {
	sink := target
	if options.Sink != "" {
		sink = options.Sink
	}
	baseline, err := client.Get(target)
	if err != nil {
		return Finding{}, false
	}

	if finding, ok := authBypass(client, options, sink, target, baseline); ok {
		return finding, true
	}
	if finding, ok := exposedHeaders(client, options, sink, target, baseline); ok {
		return finding, true
	}
	if finding, ok := jsonSpaces(client, options, sink, target, baseline); ok {
		return finding, true
	}
	if finding, ok := optionsHead(client, options, sink, target); ok {
		return finding, true
	}
	if finding, ok := reflected(client, options, sink, target, baseline); ok {
		return finding, true
	}
	if options.Aggressive {
		if finding, ok := statusGadget(client, options, sink, target); ok {
			return finding, true
		}
	}
	return Finding{}, false
}

func authBypass(client *httpx.Client, options Options, sink, target string, baseline *httpx.Response) (Finding, bool) {
	if baseline.Status != 401 && baseline.Status != 403 {
		return Finding{}, false
	}
	for _, body := range payload.AuthBodies() {
		if _, err := pollute(client, options, sink, body); err != nil {
			continue
		}
		probe, err := client.Get(target)
		if err != nil {
			continue
		}
		if probe.Status >= 200 && probe.Status < 300 {
			return Finding{
				URL: target, Sink: sink, Gadget: "auth-bypass", Payload: body,
				Detail:     "polluting common gate properties flipped the response from " + itoa(baseline.Status) + " to " + itoa(probe.Status) + warning,
				Confidence: "high",
			}, true
		}
	}
	return Finding{}, false
}

func itoa(n int) string {
	return strconv.Itoa(n)
}

func exposedHeaders(client *httpx.Client, options Options, sink, target string, baseline *httpx.Response) (Finding, bool) {
	if baseline.Header.Get("Access-Control-Expose-Headers") != "" {
		return Finding{}, false
	}
	canary := payload.Canary()
	for _, body := range payload.ExposedHeaderBodies(canary) {
		if _, err := pollute(client, options, sink, body); err != nil {
			continue
		}
		probe, err := client.Get(target)
		if err != nil {
			continue
		}
		if strings.Contains(probe.Header.Get("Access-Control-Expose-Headers"), canary) {
			return Finding{
				URL: target, Sink: sink, Gadget: "exposed-headers", Payload: body,
				Detail:     "polluting Object.prototype.exposedHeaders added an Access-Control-Expose-Headers response header" + warning,
				Confidence: "high",
			}, true
		}
	}
	return Finding{}, false
}

func jsonSpaces(client *httpx.Client, options Options, sink, target string, baseline *httpx.Response) (Finding, bool) {
	if width(baseline.Body) == 7 {
		return Finding{}, false
	}
	for _, body := range payload.SpacesBodies(7) {
		if _, err := pollute(client, options, sink, body); err != nil {
			continue
		}
		probe, err := client.Get(target)
		if err != nil || width(probe.Body) != 7 {
			continue
		}
		confidence := "medium"
		if confirmSpaces(client, options, sink, target) {
			confidence = "high"
		}
		return Finding{
			URL: target, Sink: sink, Gadget: "json-spaces", Payload: body,
			Detail:     "polluting Object.prototype 'json spaces' reformatted the JSON response to a distinctive width" + warning,
			Confidence: confidence,
		}, true
	}
	return Finding{}, false
}

func confirmSpaces(client *httpx.Client, options Options, sink, target string) bool {
	for _, body := range payload.SpacesBodies(11) {
		if _, err := pollute(client, options, sink, body); err != nil {
			continue
		}
		probe, err := client.Get(target)
		if err == nil && width(probe.Body) == 11 {
			return true
		}
	}
	return false
}

func optionsHead(client *httpx.Client, options Options, sink, target string) (Finding, bool) {
	baseline, err := client.Send("OPTIONS", target, "", "")
	if err != nil || !strings.Contains(baseline.Header.Get("Allow"), "HEAD") {
		return Finding{}, false
	}
	for _, body := range payload.HeadBodies() {
		if _, pollErr := pollute(client, options, sink, body); pollErr != nil {
			continue
		}
		probe, probeErr := client.Send("OPTIONS", target, "", "")
		if probeErr != nil {
			continue
		}
		if !strings.Contains(probe.Header.Get("Allow"), "HEAD") {
			return Finding{
				URL: target, Sink: sink, Gadget: "options-head", Payload: body,
				Detail:     "polluting Object.prototype.head removed HEAD from the OPTIONS Allow header" + warning,
				Confidence: "high",
			}, true
		}
	}
	return Finding{}, false
}

func reflected(client *httpx.Client, options Options, sink, target string, baseline *httpx.Response) (Finding, bool) {
	property := payload.Canary()
	value := payload.Canary()
	if strings.Contains(baseline.Body, value) {
		return Finding{}, false
	}
	for _, body := range payload.ReflectBodies(property, value) {
		if _, err := pollute(client, options, sink, body); err != nil {
			continue
		}
		probe, err := client.Get(target)
		if err == nil && strings.Contains(probe.Body, value) {
			return Finding{
				URL: target, Sink: sink, Gadget: "reflected-property", Payload: body,
				Detail:     "a polluted prototype property surfaced in a later response" + warning,
				Confidence: "medium",
			}, true
		}
	}
	queryProperty := payload.Canary()
	queryValue := payload.Canary()
	for _, vector := range payload.QueryVectors(queryProperty, queryValue) {
		if _, err := client.Get(join(sink, vector)); err != nil {
			continue
		}
		probe, err := client.Get(target)
		if err == nil && strings.Contains(probe.Body, queryValue) {
			return Finding{
				URL: target, Sink: sink, Gadget: "reflected-property", Payload: vector,
				Detail:     "a prototype property polluted through the query string surfaced in a later response" + warning,
				Confidence: "medium",
			}, true
		}
	}
	formProperty := payload.Canary()
	formValue := payload.Canary()
	for _, vector := range payload.QueryVectors(formProperty, formValue) {
		if _, err := client.Send("POST", sink, vector, "application/x-www-form-urlencoded"); err != nil {
			continue
		}
		probe, err := client.Get(target)
		if err == nil && strings.Contains(probe.Body, formValue) {
			return Finding{
				URL: target, Sink: sink, Gadget: "reflected-property", Payload: vector,
				Detail:     "a prototype property polluted through a form-encoded body surfaced in a later response" + warning,
				Confidence: "medium",
			}, true
		}
	}
	return Finding{}, false
}

func statusGadget(client *httpx.Client, options Options, sink, target string) (Finding, bool) {
	baseline, err := client.Send("POST", target, "{", "application/json")
	if err != nil {
		return Finding{}, false
	}
	if confirmStatus(client, options, sink, target, options.Status, baseline.Status) &&
		confirmStatus(client, options, sink, target, 418, baseline.Status) {
		return Finding{
			URL: target, Sink: sink, Gadget: "status-override",
			Payload:    payload.StatusBodies(options.Status)[0],
			Detail:     "polluting Object.prototype.status changed the error response status code" + warning,
			Confidence: "high",
		}, true
	}
	return Finding{}, false
}

func confirmStatus(client *httpx.Client, options Options, sink, target string, code, baseline int) bool {
	if code == baseline {
		return false
	}
	for _, body := range payload.StatusBodies(code) {
		if _, err := pollute(client, options, sink, body); err != nil {
			continue
		}
		probe, err := client.Send("POST", target, "{", "application/json")
		if err == nil && probe.Status == code {
			return true
		}
	}
	return false
}

func width(body string) int {
	for index := 0; index < len(body); index++ {
		if body[index] != '\n' {
			continue
		}
		count := 0
		position := index + 1
		for position < len(body) && body[position] == ' ' {
			count++
			position++
		}
		if count > 0 && position < len(body) && (body[position] == '"' || body[position] == '}') {
			return count
		}
	}
	return 0
}

func join(target, query string) string {
	if strings.Contains(target, "?") {
		return target + "&" + query
	}
	return target + "?" + query
}
