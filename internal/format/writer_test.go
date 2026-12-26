package format

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/presenter/models"
)

func Test_MakeScanResultWriter(t *testing.T) {
	tests := []struct {
		outputs []string
		wantErr assert.ErrorAssertionFunc
	}{
		{
			outputs: []string{"json"},
			wantErr: assert.NoError,
		},
		{
			outputs: []string{"table", "json"},
			wantErr: assert.NoError,
		},
		{
			outputs: []string{"unknown"},
			wantErr: func(t assert.TestingT, err error, bla ...any) bool {
				return assert.ErrorContains(t, err, `unsupported output format "unknown", supported formats are: [`)
			},
		},
	}

	for _, tt := range tests {
		_, err := MakeScanResultWriter(tt.outputs, "", PresentationConfig{})
		tt.wantErr(t, err)
	}
}

func Test_MakeScanResultWriter_template(t *testing.T) {
	dir := t.TempDir()
	writeFile := func(name, contents string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(contents), 0600))
		return p
	}

	valid := writeFile("valid.tmpl", `{{range .Matches}}{{.Vulnerability.ID}}{{end}}`)
	unclosed := writeFile("unclosed.tmpl", `{{range .Matches}}{{.Vulnerability.ID}}`)
	unknownFunction := writeFile("unknown-function.tmpl", `{{notAFunction .Matches}}`)

	tests := []struct {
		name     string
		output   string
		template string
		wantErr  require.ErrorAssertionFunc
	}{
		{
			name:     "valid template",
			output:   "template",
			template: valid,
			wantErr:  require.NoError,
		},
		{
			name:   "no template file given",
			output: "template",
			wantErr: func(t require.TestingT, err error, _ ...any) {
				require.ErrorContains(t, err, "unable to get output template")
			},
		},
		{
			name:     "template file does not exist",
			output:   "template",
			template: filepath.Join(dir, "missing.tmpl"),
			wantErr: func(t require.TestingT, err error, _ ...any) {
				require.ErrorContains(t, err, "unable to get output template")
			},
		},
		{
			name:     "template path is a directory",
			output:   "template",
			template: dir,
			wantErr: func(t require.TestingT, err error, _ ...any) {
				require.ErrorContains(t, err, "unable to get output template")
			},
		},
		{
			name:     "invalid syntax",
			output:   "template",
			template: unclosed,
			wantErr: func(t require.TestingT, err error, _ ...any) {
				require.ErrorContains(t, err, "unable to parse template")
			},
		},
		{
			name:     "unknown function",
			output:   "template",
			template: unknownFunction,
			wantErr: func(t require.TestingT, err error, _ ...any) {
				require.ErrorContains(t, err, `function "notAFunction" not defined`)
			},
		},
		{
			name:     "template is not checked for other formats",
			output:   "json",
			template: unclosed,
			wantErr:  require.NoError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := MakeScanResultWriter([]string{tt.output}, "", PresentationConfig{TemplateFilePath: tt.template})
			tt.wantErr(t, err)
		})
	}

	t.Run("invalid template keeps an existing report", func(t *testing.T) {
		report := writeFile("report.txt", "previous report")

		_, err := MakeScanResultWriter([]string{"template=" + report}, "", PresentationConfig{TemplateFilePath: unclosed})
		require.Error(t, err)

		contents, err := os.ReadFile(report)
		require.NoError(t, err)
		require.Equal(t, "previous report", string(contents))
	})
}

func Test_MakeScanResultWriter_templateFromPipe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("/dev/fd is not available on windows")
	}

	// equivalent to: -t <(echo -n "$contents")
	pipe := func(t *testing.T, contents string) string {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		t.Cleanup(func() { _ = r.Close() })
		_, err = w.WriteString(contents)
		require.NoError(t, err)
		require.NoError(t, w.Close())
		return fmt.Sprintf("/dev/fd/%d", r.Fd())
	}

	t.Run("valid template is used by every output", func(t *testing.T) {
		first, second := filepath.Join(t.TempDir(), "first.txt"), filepath.Join(t.TempDir(), "second.txt")

		writer, err := MakeScanResultWriter(
			[]string{"template=" + first, "template=" + second}, "",
			PresentationConfig{TemplateFilePath: pipe(t, "{{len .Matches}} matches")},
		)
		require.NoError(t, err)
		require.NoError(t, writer.Write(models.PresenterConfig{}))

		for _, report := range []string{first, second} {
			contents, err := os.ReadFile(report)
			require.NoError(t, err)
			require.Equal(t, "0 matches", string(contents))
		}
	})

	t.Run("invalid template", func(t *testing.T) {
		_, err := MakeScanResultWriter([]string{"template"}, "", PresentationConfig{TemplateFilePath: pipe(t, "{{range .Matches}}")})
		require.ErrorContains(t, err, "unable to parse template")
	})
}

func Test_newSBOMMultiWriter(t *testing.T) {
	type writerConfig struct {
		format string
		file   string
	}

	tmp := t.TempDir()

	testName := func(options []scanResultWriterDescription, err bool) string {
		var out []string
		for _, opt := range options {
			out = append(out, string(opt.Format)+"="+opt.Path)
		}
		errs := ""
		if err {
			errs = "(err)"
		}
		return strings.Join(out, ", ") + errs
	}

	tests := []struct {
		outputs  []scanResultWriterDescription
		err      bool
		expected []writerConfig
	}{
		{
			outputs: []scanResultWriterDescription{},
			err:     true,
		},
		{
			outputs: []scanResultWriterDescription{
				{
					Format: "table",
					Path:   "",
				},
			},
			expected: []writerConfig{
				{
					format: "table",
				},
			},
		},
		{
			outputs: []scanResultWriterDescription{
				{
					Format: "json",
				},
			},
			expected: []writerConfig{
				{
					format: "json",
				},
			},
		},
		{
			outputs: []scanResultWriterDescription{
				{
					Format: "json",
					Path:   "test-2.json",
				},
			},
			expected: []writerConfig{
				{
					format: "json",
					file:   "test-2.json",
				},
			},
		},
		{
			outputs: []scanResultWriterDescription{
				{
					Format: "json",
					Path:   "test-3/1.json",
				},
				{
					Format: "spdx-json",
					Path:   "test-3/2.json",
				},
			},
			expected: []writerConfig{
				{
					format: "json",
					file:   "test-3/1.json",
				},
				{
					format: "spdx-json",
					file:   "test-3/2.json",
				},
			},
		},
		{
			outputs: []scanResultWriterDescription{
				{
					Format: "text",
				},
				{
					Format: "spdx-json",
					Path:   "test-4.json",
				},
			},
			expected: []writerConfig{
				{
					format: "text",
				},
				{
					format: "spdx-json",
					file:   "test-4.json",
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(testName(test.outputs, test.err), func(t *testing.T) {
			outputs := test.outputs
			for i := range outputs {
				if outputs[i].Path != "" {
					outputs[i].Path = filepath.Join(tmp, outputs[i].Path)
				}
			}

			mw, err := newMultiWriter(outputs...)

			if test.err {
				assert.Error(t, err)
				return
			} else {
				assert.NoError(t, err)
			}
			// release file handles so the temp dir can be removed (required on windows)
			t.Cleanup(func() {
				for _, w := range mw.writers {
					if c, ok := w.(io.Closer); ok {
						_ = c.Close()
					}
				}
			})

			assert.Len(t, mw.writers, len(test.expected))

			for i, e := range test.expected {
				switch w := mw.writers[i].(type) {
				case *scanResultStreamWriter:
					assert.Equal(t, string(w.format), e.format)
					assert.NotNil(t, w.out)
					if e.file != "" {
						assert.FileExists(t, filepath.Join(tmp, e.file))
					}
				case *scanResultPublisher:
					assert.Equal(t, string(w.format), e.format)
				default:
					t.Fatalf("unknown writer type: %T", w)
				}

			}
		})
	}
}

func Test_newSBOMWriterDescription(t *testing.T) {
	home, err := os.UserHomeDir()
	require.NoError(t, err)

	tests := []struct {
		name     string
		path     string
		expected string
	}{
		{
			name:     "expand home dir",
			path:     "~/place.txt",
			expected: filepath.Join(home, "place.txt"),
		},
		{
			name:     "passthrough other paths",
			path:     "/other/place.txt",
			expected: "/other/place.txt",
		},
		{
			name:     "no path",
			path:     "",
			expected: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := newWriterDescription("table", tt.path, PresentationConfig{})
			assert.Equal(t, tt.expected, o.Path)
		})
	}
}
