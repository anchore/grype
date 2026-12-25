package ui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wagoodman/go-partybus"

	"github.com/anchore/grype/internal/bus"
)

type recordingPublisher struct {
	events []partybus.Event
}

func (p *recordingPublisher) Publish(e partybus.Event) {
	p.events = append(p.events, e)
}

func TestUI_nonTerminalStdin(t *testing.T) {
	redirected := filepath.Join(t.TempDir(), "sbom.json")
	require.NoError(t, os.WriteFile(redirected, []byte("{}"), 0600))

	tests := []struct {
		name string
		path string
	}{
		{name: "null device", path: os.DevNull},
		{name: "redirected file", path: redirected},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			stdin, err := os.Open(test.path)
			require.NoError(t, err)

			originalStdin := os.Stdin
			os.Stdin = stdin
			publisher := &recordingPublisher{}
			bus.Set(publisher)
			t.Cleanup(func() {
				os.Stdin = originalStdin
				bus.Set(nil)
				require.NoError(t, stdin.Close())
			})

			ux := New(true)
			require.NoError(t, ux.Setup(nil))
			require.NoError(t, ux.Teardown(false))

			// an exit event here means the UI failed to start, which interrupts the whole run
			assert.Empty(t, publisher.events)

			// the UI must leave stdin unread so that it is still available as scan input
			offset, err := stdin.Seek(0, 1)
			require.NoError(t, err)
			assert.Zero(t, offset)
		})
	}
}
