package main

import (
	"strings"
	"testing"

	"github.com/falcosecurity/plugin-sdk-go/pkg/sdk/plugins/source"
)

func TestExtractValue(t *testing.T) {
	var event nodropEvent
	event.Evt.Type = "openat"
	event.Evt.TID = 42
	event.Evt.CPU = 3
	event.Evt.Args = map[string]string{"name": "/etc/shadow", "fd": "7"}

	tests := []struct {
		field uint64
		want  interface{}
	}{
		{0, "openat"},
		{1, uint64(42)},
		{2, uint64(3)},
		{3, "/etc/shadow"},
		{4, "7"},
	}
	for _, test := range tests {
		got, err := extractValue(test.field, &event)
		if err != nil || got != test.want {
			t.Fatalf("field %d: got %#v, %v; want %#v", test.field, got, err, test.want)
		}
	}
	if _, err := extractValue(99, &event); err == nil {
		t.Fatal("unsupported field unexpectedly succeeded")
	}
}

func TestScanJSONLines(t *testing.T) {
	events := make(chan source.PushEvent, 2)
	scanJSONLines(strings.NewReader("{\"evt\":1}\n\n{\"evt\":2}\n"), events)
	close(events)

	var got []string
	for event := range events {
		if event.Err != nil {
			t.Fatal(event.Err)
		}
		got = append(got, string(event.Data))
	}
	if len(got) != 2 || got[0] != `{"evt":1}` || got[1] != `{"evt":2}` {
		t.Fatalf("unexpected events: %#v", got)
	}
}
