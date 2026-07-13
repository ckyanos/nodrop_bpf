package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/falcosecurity/plugin-sdk-go/pkg/sdk"
	"github.com/falcosecurity/plugin-sdk-go/pkg/sdk/plugins"
	"github.com/falcosecurity/plugin-sdk-go/pkg/sdk/plugins/extractor"
	"github.com/falcosecurity/plugin-sdk-go/pkg/sdk/plugins/source"
)

type Plugin struct {
	plugins.BasePlugin
}

type nodropEvent struct {
	Evt struct {
		Time string            `json:"time"`
		Type string            `json:"type"`
		TID  uint64            `json:"tid"`
		CPU  uint64            `json:"cpu"`
		Args map[string]string `json:"args"`
	} `json:"evt"`
}

func init() {
	plugins.SetFactory(func() plugins.Plugin {
		p := &Plugin{}
		source.Register(p)
		extractor.Register(p)
		return p
	})
}

func (p *Plugin) Info() *plugins.Info {
	return &plugins.Info{
		ID:                  1207,
		Name:                "nodrop-bpf",
		Description:         "NoDrop BPF JSONL source plugin",
		Contact:             "NoDrop BPF maintainers",
		Version:             "0.1.0",
		EventSource:         "nodrop",
		ExtractEventSources: []string{"nodrop"},
	}
}

func (p *Plugin) Init(config string) error { return nil }

func (p *Plugin) OpenParams() ([]sdk.OpenParam, error) {
	return []sdk.OpenParam{{Value: "/tmp/nodrop.fifo", Desc: "NoDrop JSONL FIFO"}}, nil
}

func (p *Plugin) Open(params string) (source.Instance, error) {
	path := strings.TrimSpace(params)
	if path == "" {
		path = "/tmp/nodrop.fifo"
	}
	// RDWR avoids blocking Falco startup until the first monitor writer opens
	// the FIFO, while still allowing Close to interrupt a blocked scan.
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return p.openReader(f)
}

func (p *Plugin) openReader(r io.ReadCloser) (source.Instance, error) {
	events := make(chan source.PushEvent, 1)
	go func() {
		defer close(events)
		scanJSONLines(r, events)
	}()
	return source.NewPushInstance(events, source.WithInstanceClose(func() { _ = r.Close() }))
}

func scanJSONLines(r io.Reader, events chan<- source.PushEvent) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		if len(line) != 0 {
			events <- source.PushEvent{Data: line}
		}
	}
	if err := scanner.Err(); err != nil && !strings.Contains(err.Error(), "file already closed") {
		events <- source.PushEvent{Err: err}
	}
}

func (p *Plugin) String(evt sdk.EventReader) (string, error) {
	data, err := io.ReadAll(evt.Reader())
	return string(data), err
}

func (p *Plugin) Fields() []sdk.FieldEntry {
	return []sdk.FieldEntry{
		{Type: "string", Name: "nodrop.type", Display: "Event type", Desc: "NoDrop event type"},
		{Type: "uint64", Name: "nodrop.tid", Display: "Thread ID", Desc: "Originating thread ID"},
		{Type: "uint64", Name: "nodrop.cpu", Display: "CPU", Desc: "Originating CPU"},
		{Type: "string", Name: "nodrop.path", Display: "Path", Desc: "Best available path argument"},
		{Type: "string", Name: "nodrop.fd", Display: "File descriptor", Desc: "Event fd argument"},
	}
}

func (p *Plugin) Extract(req sdk.ExtractRequest, evt sdk.EventReader) error {
	var event nodropEvent
	if err := json.NewDecoder(evt.Reader()).Decode(&event); err != nil {
		return err
	}
	value, err := extractValue(req.FieldID(), &event)
	if err != nil {
		return fmt.Errorf("%w: %s", err, req.Field())
	}
	req.SetValue(value)
	return nil
}

func extractValue(fieldID uint64, event *nodropEvent) (interface{}, error) {
	switch fieldID {
	case 0:
		return event.Evt.Type, nil
	case 1:
		return event.Evt.TID, nil
	case 2:
		return event.Evt.CPU, nil
	case 3:
		for _, key := range []string{"name", "path", "pathname", "filename"} {
			if value := event.Evt.Args[key]; value != "" {
				return value, nil
			}
		}
		return "", nil
	case 4:
		return event.Evt.Args["fd"], nil
	default:
		return nil, fmt.Errorf("unsupported field id %d", fieldID)
	}
}

func main() {}
