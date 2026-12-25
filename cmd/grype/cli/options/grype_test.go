package options

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_flatten(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		expected []string
	}{
		{
			name:     "single value",
			input:    []string{"docker"},
			expected: []string{"docker"},
		},
		{
			name:     "comma-separated values",
			input:    []string{"docker,registry"},
			expected: []string{"docker", "registry"},
		},
		{
			name:     "multiple entries with commas",
			input:    []string{"docker,registry", "podman"},
			expected: []string{"docker", "registry", "podman"}, // preserves order
		},
		{
			name:     "whitespace trimming",
			input:    []string{" docker , registry "},
			expected: []string{"docker", "registry"},
		},
		{
			name:     "empty input",
			input:    []string{},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := flatten(tt.input)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestGrype_PostLoad_sourceName(t *testing.T) {
	tests := []struct {
		name         string
		opts         Grype
		expectedName string
	}{
		{
			name:         "source-name sets name",
			opts:         Grype{SourceName: "my-project", SourceVersion: "1.2.3"},
			expectedName: "my-project",
		},
		{
			name:         "source-name takes precedence over name",
			opts:         Grype{Name: "from-name", SourceName: "from-source-name"},
			expectedName: "from-source-name",
		},
		{
			name:         "name is preserved without source-name",
			opts:         Grype{Name: "from-name"},
			expectedName: "from-name",
		},
		{
			name:         "neither set",
			opts:         Grype{},
			expectedName: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.NoError(t, tt.opts.PostLoad())
			assert.Equal(t, tt.expectedName, tt.opts.Name)
		})
	}
}
