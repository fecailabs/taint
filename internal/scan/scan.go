package scan

import (
	"sort"
	"strings"
	"sync"

	"github.com/fecailabs/taint/internal/httpx"
	"github.com/fecailabs/taint/internal/payload"
)

type Finding struct {
	URL        string `json:"url"`
	Gadget     string `json:"gadget"`
	Payload    string `json:"payload"`
	Detail     string `json:"detail"`
	Confidence string `json:"confidence"`
}

type Options struct {
	Status      int
	Concurrency int
}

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
	baseline, err := client.Get(target)
	if err != nil {
		return Finding{}, false
	}

	for _, body := range payload.StatusBodies(options.Status) {
		if _, pollErr := client.PostJSON(target, body); pollErr != nil {
			continue
		}
		probe, probeErr := client.Get(target)
		if probeErr != nil {
			continue
		}
		if probe.Status == options.Status && baseline.Status != options.Status {
			return Finding{
				URL: target, Gadget: "status-override", Payload: body,
				Detail: "polluting Object.prototype.status changed the response status code", Confidence: "high",
			}, true
		}
	}

	baseIndented := indented(baseline.Body)
	for _, body := range payload.SpacesBodies() {
		if _, pollErr := client.PostJSON(target, body); pollErr != nil {
			continue
		}
		probe, probeErr := client.Get(target)
		if probeErr != nil {
			continue
		}
		if !baseIndented && indented(probe.Body) && looksJSON(probe.Body) {
			return Finding{
				URL: target, Gadget: "json-spaces", Payload: body,
				Detail: "polluting Object.prototype 'json spaces' reformatted the JSON response", Confidence: "high",
			}, true
		}
	}

	property := payload.Canary()
	value := payload.Canary()
	if strings.Contains(baseline.Body, value) {
		return Finding{}, false
	}
	for _, body := range payload.ReflectBodies(property, value) {
		if _, pollErr := client.PostJSON(target, body); pollErr != nil {
			continue
		}
		probe, probeErr := client.Get(target)
		if probeErr != nil {
			continue
		}
		if strings.Contains(probe.Body, value) {
			return Finding{
				URL: target, Gadget: "reflected-property", Payload: body,
				Detail: "a polluted prototype property surfaced in a later response", Confidence: "medium",
			}, true
		}
	}
	return Finding{}, false
}

func indented(body string) bool {
	return strings.Contains(body, "\n          \"") || strings.Contains(body, "\n          }")
}

func looksJSON(body string) bool {
	trimmed := strings.TrimSpace(body)
	return strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
}
