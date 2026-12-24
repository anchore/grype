package options

import (
	"reflect"
	"strings"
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

func Test_yamlTagsMatchMapstructureTags(t *testing.T) {
	assertTagsMatch(t, reflect.TypeOf(Grype{}), "", map[reflect.Type]bool{})
}

func assertTagsMatch(t *testing.T, typ reflect.Type, path string, seen map[reflect.Type]bool) {
	t.Helper()
	for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Map {
		typ = typ.Elem()
	}
	if typ.Kind() != reflect.Struct || seen[typ] {
		return
	}
	seen[typ] = true
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if !field.IsExported() {
			continue
		}
		yamlName, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
		mapstructureName, _, _ := strings.Cut(field.Tag.Get("mapstructure"), ",")
		if field.Tag.Get("yaml") != "" && field.Tag.Get("mapstructure") != "" {
			assert.Equal(t, mapstructureName, yamlName, "yaml tag of %s%s does not match the key it is read from", path, field.Name)
		}
		assertTagsMatch(t, field.Type, path+field.Name+".", seen)
	}
}
