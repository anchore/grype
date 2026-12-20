package tarutil

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewWriter(t *testing.T) {
	tests := []struct {
		name        string
		archivePath string
		wantErr     bool
	}{
		{
			name:        "tar.gz compressor",
			archivePath: "test.tar.gz",
			wantErr:     false,
		},
		{
			name:        "tar.zst compressor",
			archivePath: "test.tar.zst",
			wantErr:     false,
		},
		{
			name:        "tar compressor",
			archivePath: "test.tar",
			wantErr:     false,
		},
		{
			name:        "unsupported compressor",
			archivePath: "test.txt",
			wantErr:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			testFilePath := "testfile"
			testString := "hello world"
			require.NoError(t, os.WriteFile(testFilePath, []byte(testString), 0644))

			archivePath := filepath.Join(dir, tt.archivePath)

			w, err := NewWriter(archivePath)
			if tt.wantErr {
				require.Error(t, err)
				return
			} else {
				require.NoError(t, err)
			}

			entry := NewEntryFromFilePath(testFilePath)

			err = w.WriteEntry(entry)
			require.NoError(t, err)

			err = w.Close()
			require.NoError(t, err)

			_, err = os.Stat(archivePath)
			assert.NoError(t, err)

			var r io.Reader
			f, err := os.Open(archivePath)
			require.NoError(t, err)
			defer f.Close()

			switch {
			case strings.HasSuffix(archivePath, ".tar.gz"):
				r, err = gzip.NewReader(f)
				require.NoError(t, err)
			case strings.HasSuffix(archivePath, ".tar.zst"):
				r, err = zstd.NewReader(f)
				require.NoError(t, err)
			case strings.HasSuffix(archivePath, ".tar"):
				r = f
			default:
				t.Fatalf("unsupported archive type: %s", archivePath)
			}

			tr := tar.NewReader(r)
			hdr, err := tr.Next()
			require.NoError(t, err)

			assert.Equal(t, testFilePath, hdr.Name)
			assert.Equal(t, int64(len(testString)), hdr.Size)

			content, err := io.ReadAll(tr)
			require.NoError(t, err)
			assert.Equal(t, testString, string(content))
		})
	}
}

type trackingWriteCloser struct {
	bytes.Buffer
	closed bool
}

func (w *trackingWriteCloser) Close() error {
	w.closed = true
	return nil
}

func TestNewShellCompressor_EmptyCommand(t *testing.T) {
	for _, cmd := range []string{"", "   \t  "} {
		t.Run(fmt.Sprintf("%q", cmd), func(t *testing.T) {
			var out bytes.Buffer
			sc, err := newShellCompressor(cmd, &out)
			require.Error(t, err)
			assert.Nil(t, sc)
		})
	}
}

func TestWriter_CloseClosesCompressorOnTarError(t *testing.T) {
	comp := &trackingWriteCloser{}
	tw := tar.NewWriter(comp)
	// Write a header without its body so tw.Close() returns a missed-writing error.
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name: "incomplete.txt",
		Mode: 0644,
		Size: 100,
	}))

	w := &writer{
		compressor: comp,
		writer:     tw,
	}

	err := w.Close()
	require.Error(t, err)
	assert.True(t, comp.closed, "compressor must be closed even when tar writer close fails")
}

const shellCompressorHelperEnv = "GO_WANT_SHELL_COMPRESSOR_HELPER"

func TestShellCompressorHelperProcess(_ *testing.T) {
	if os.Getenv(shellCompressorHelperEnv) != "1" {
		return
	}
	_, _ = io.Copy(os.Stdout, os.Stdin)
	for range 50 {
		_, _ = fmt.Fprintln(os.Stderr, "helper compressor stderr output")
	}
	os.Exit(0)
}

func startHelperShellCompressor(t *testing.T, out io.Writer) *shellCompressor {
	t.Helper()
	t.Setenv(shellCompressorHelperEnv, "1")
	helperCmd := fmt.Sprintf("'%s' -test.run=^TestShellCompressorHelperProcess$", os.Args[0])
	sc, err := newShellCompressor(helperCmd, out)
	require.NoError(t, err)
	return sc
}

func TestShellCompressor_CloseReapsProcessAfterPipeCloseError(t *testing.T) {
	var out bytes.Buffer
	sc := startHelperShellCompressor(t, &out)

	_, err := sc.Write([]byte("payload"))
	require.NoError(t, err)

	// Close the stdin pipe prematurely so sc.Close() hits an error closing sc.pipe.
	require.NoError(t, sc.pipe.Close())

	err = sc.Close()
	require.Error(t, err)
	assert.NotNil(t, sc.cmd.ProcessState, "child process must be waited/reaped even when closing stdin pipe fails")
	assert.Equal(t, "payload", out.String())
}

func TestShellCompressor_CloseDrainsStderrBeforeReturning(t *testing.T) {
	var out bytes.Buffer
	sc := startHelperShellCompressor(t, &out)

	_, err := sc.Write([]byte("hello"))
	require.NoError(t, err)
	require.NoError(t, sc.Close())

	select {
	case <-sc.stderrDone:
	default:
		t.Fatal("stderr reader goroutine must finish before Close returns")
	}
	assert.Equal(t, "hello", out.String())
}
