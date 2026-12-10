package sevenzip_test

import (
	"bytes"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"testing/fstest"
	"testing/iotest"
	"time"

	"github.com/bodgit/sevenzip"
	"github.com/bodgit/sevenzip/internal/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
)

const (
	testNoHeaderCompression = "no header compression"
	testPassword            = "password"
	testT07z                = "t0.7z"
)

func reader(r io.Reader) io.Reader {
	return r
}

var errCRCMismatch = errors.New("CRC doesn't match")

func extractFile(tb testing.TB, r io.Reader, h hash.Hash, f *sevenzip.File) error {
	tb.Helper()

	h.Reset()

	if _, err := io.Copy(h, r); err != nil {
		return fmt.Errorf("error extracting file: %w", err)
	}

	if f.UncompressedSize > 0 && f.CRC32 == 0 {
		tb.Log("archive member", f.Name, "has no CRC")

		return nil
	}

	if !util.CRC32Equal(h.Sum(nil), f.CRC32) {
		return errCRCMismatch
	}

	return nil
}

//nolint:lll
func extractArchive(tb testing.TB, r *sevenzip.Reader, stream int, h hash.Hash, fn func(io.Reader) io.Reader, optimised bool) (err error) {
	tb.Helper()

	for _, f := range r.File {
		if stream >= 0 && f.Stream != stream {
			continue
		}

		var rc io.ReadCloser

		rc, err = f.Open()
		if err != nil {
			return fmt.Errorf("error opening file: %w", err)
		}

		defer func() {
			err = errors.Join(err, rc.Close())
		}()

		if err = extractFile(tb, fn(rc), h, f); err != nil {
			return err
		}

		if optimised {
			if err = rc.Close(); err != nil {
				return fmt.Errorf("error closing: %w", err)
			}
		}
	}

	return nil
}

//nolint:funlen
func TestOpenReader(t *testing.T) {
	t.Parallel()

	tables := []struct {
		name, file string
		volumes    []string
		err        error
	}{
		{
			name: testNoHeaderCompression,
			file: testT07z,
		},
		{
			name: "with header compression",
			file: "t1.7z",
		},
		{
			name: "multiple volume",
			file: "multi.7z.001",
			volumes: []string{
				"multi.7z.001",
				"multi.7z.002",
				"multi.7z.003",
				"multi.7z.004",
				"multi.7z.005",
				"multi.7z.006",
			},
		},
		{
			name: "empty streams and files",
			file: "empty.7z",
		},
		{
			name: "empty2",
			file: "empty2.7z",
		},
		{
			name: "bcj2",
			file: "bcj2.7z",
		},
		{
			name: "bzip2",
			file: "bzip2.7z",
		},
		{
			name: "copy",
			file: "copy.7z",
		},
		{
			name: "deflate",
			file: "deflate.7z",
		},
		{
			name: "delta",
			file: "delta.7z",
		},
		{
			name: "lzma",
			file: "lzma.7z",
		},
		{
			name: "lzma2",
			file: "lzma2.7z",
		},
		{
			name: "complex",
			file: "lzma1900.7z",
		},
		{
			name: "lz4",
			file: "lz4.7z",
		},
		{
			name: "brotli",
			file: "brotli.7z",
		},
		{
			name: "zstd",
			file: "zstd.7z",
		},
		{
			name: "sfx",
			file: "sfx.exe",
		},
		{
			name: "bcj",
			file: "bcj.7z",
		},
		{
			name: "ppc",
			file: "ppc.7z",
		},
		{
			name: "arm",
			file: "arm.7z",
		},
		{
			name: "sparc",
			file: "sparc.7z",
		},
		{
			name: "issue 87",
			file: "issue87.7z",
		},
		{
			name: "issue 112",
			file: "file_and_empty.7z",
		},
		{
			name: "issue 113",
			file: "COMPRESS-492.7z",
			err:  sevenzip.ErrMissingUnpackInfo,
		},
		{
			name: "arm64",
			file: "arm64.7z",
		},
		{
			name: "ppmd",
			file: "ppmd.7z",
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			r, err := sevenzip.OpenReader(filepath.Join("testdata", table.file))
			if table.err == nil {
				require.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, table.err)

				return
			}

			defer func() {
				if err := r.Close(); err != nil {
					t.Fatal(err)
				}
			}()

			volumes := []string{}

			if table.volumes != nil {
				for _, v := range table.volumes {
					volumes = append(volumes, filepath.Join("testdata", v))
				}
			} else {
				volumes = append(volumes, filepath.Join("testdata", table.file))
			}

			assert.Equal(t, volumes, r.Volumes())

			if err := extractArchive(t, &r.Reader, -1, crc32.NewIEEE(), iotest.OneByteReader, true); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestOpenReaderWithPassword(t *testing.T) {
	t.Parallel()

	tables := []struct {
		name, file, password string
	}{
		{
			name:     testNoHeaderCompression,
			file:     "t2.7z",
			password: testPassword,
		},
		{
			name:     "with header compression",
			file:     "t3.7z",
			password: testPassword,
		},
		{
			name:     "unencrypted headers compressed files",
			file:     "t4.7z",
			password: testPassword,
		},
		{
			name:     "unencrypted headers uncompressed files",
			file:     "t5.7z",
			password: testPassword,
		},
		{
			name:     "issue 75",
			file:     "7zcracker.7z",
			password: "876",
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			r, err := sevenzip.OpenReaderWithPassword(filepath.Join("testdata", table.file), table.password)
			if err != nil {
				t.Fatal(err)
			}

			defer func() {
				if err := r.Close(); err != nil {
					t.Fatal(err)
				}
			}()

			if err := extractArchive(t, &r.Reader, -1, crc32.NewIEEE(), iotest.OneByteReader, true); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestOpenReaderWithWrongPassword(t *testing.T) {
	t.Parallel()

	t.Run("encrypted headers", func(t *testing.T) {
		t.Parallel()

		_, err := sevenzip.OpenReaderWithPassword(filepath.Join("testdata", "t2.7z"), "notpassword")

		var e *sevenzip.ReadError
		if assert.ErrorAs(t, err, &e) {
			assert.True(t, e.Encrypted)
		}
	})

	t.Run("unencrypted headers compressed files", func(t *testing.T) {
		t.Parallel()

		r, err := sevenzip.OpenReaderWithPassword(filepath.Join("testdata", "t4.7z"), "notpassword")
		require.NoError(t, err)

		defer func() {
			require.NoError(t, r.Close())
		}()

		err = extractArchive(t, &r.Reader, -1, crc32.NewIEEE(), iotest.OneByteReader, true)

		var e *sevenzip.ReadError
		if assert.ErrorAs(t, err, &e) {
			assert.True(t, e.Encrypted)
		}
	})

	t.Run("unencrypted headers uncompressed files", func(t *testing.T) {
		t.Parallel()

		r, err := sevenzip.OpenReaderWithPassword(filepath.Join("testdata", "t5.7z"), "notpassword")
		require.NoError(t, err)

		defer func() {
			require.NoError(t, r.Close())
		}()

		err = extractArchive(t, &r.Reader, -1, crc32.NewIEEE(), iotest.OneByteReader, true)
		assert.ErrorIs(t, err, errCRCMismatch)
	})
}

// readMember reads the full contents of a member of the archive.
func readMember(tb testing.TB, f *sevenzip.File) []byte {
	tb.Helper()

	rc, err := f.Open()
	require.NoError(tb, err)

	defer func() {
		require.NoError(tb, rc.Close())
	}()

	b, err := io.ReadAll(rc)
	require.NoError(tb, err)

	return b
}

// TestOpenReaderWithPasswordRepeatedRead ensures that opening the same
// encrypted member more than once, including after a partial read, always
// yields the same contents. Deriving the key must not corrupt the coder
// properties that are reused for every subsequent open.
func TestOpenReaderWithPasswordRepeatedRead(t *testing.T) {
	t.Parallel()

	tables := []struct {
		name, file, password string
	}{
		{
			name:     "unencrypted headers compressed files",
			file:     "t4.7z",
			password: testPassword,
		},
		{
			name:     "unencrypted headers uncompressed files",
			file:     "t5.7z",
			password: testPassword,
		},
		{
			name:     "issue 75",
			file:     "7zcracker.7z",
			password: "876",
		},
		{
			name:     "multiple folders",
			file:     "aes7z.7z",
			password: testPassword,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			r, err := sevenzip.OpenReaderWithPassword(filepath.Join("testdata", table.file), table.password)
			require.NoError(t, err)

			defer func() {
				require.NoError(t, r.Close())
			}()

			for _, f := range r.File {
				if f.FileHeader.FileInfo().IsDir() {
					continue
				}

				want := readMember(t, f)

				require.Equal(t, f.UncompressedSize, uint64(len(want)) /*nolint:gosec*/)
				assert.Equal(t, f.CRC32, crc32.ChecksumIEEE(want))

				for range 5 {
					assert.Equal(t, want, readMember(t, f))
				}

				// A partial read that is closed early returns the stream to
				// the pool; reopening must seek back to the member start and
				// still produce identical contents.
				rc, err := f.Open()
				require.NoError(t, err)

				if partial := min(int64(len(want)), 1024) / 2; partial > 0 { //nolint:gosec
					_, err = io.CopyN(io.Discard, rc, partial)
					require.NoError(t, err)
				}

				require.NoError(t, rc.Close())

				assert.Equal(t, want, readMember(t, f))
			}
		})
	}
}

// TestOpenReaderWithWrongPasswordShortRead ensures that a wrong password can
// never silently produce empty or truncated contents: a successful read must
// return exactly the advertised number of bytes, and any failure must be
// reported (flagged as encrypted) instead of being swallowed.
func TestOpenReaderWithWrongPasswordShortRead(t *testing.T) {
	t.Parallel()

	files := []string{"t2.7z", "t3.7z", "t4.7z", "t5.7z", "aes7z.7z", "7zcracker.7z"}
	passwords := []string{"", "x", "notpassword"}

	for _, file := range files {
		for _, password := range passwords {
			t.Run(file+"/"+password, func(t *testing.T) {
				t.Parallel()

				r, err := sevenzip.OpenReaderWithPassword(filepath.Join("testdata", file), password)
				if err != nil {
					var e *sevenzip.ReadError
					require.ErrorAs(t, err, &e)
					assert.True(t, e.Encrypted)

					return
				}

				defer func() {
					require.NoError(t, r.Close())
				}()

				for _, f := range r.File {
					if f.FileHeader.FileInfo().IsDir() {
						continue
					}

					rc, err := f.Open()
					if err != nil {
						var e *sevenzip.ReadError
						require.ErrorAs(t, err, &e)
						assert.True(t, e.Encrypted)

						continue
					}

					b, err := io.ReadAll(rc)
					require.NoError(t, rc.Close())

					if err != nil {
						var e *sevenzip.ReadError
						require.ErrorAs(t, err, &e)
						assert.True(t, e.Encrypted)

						continue
					}

					assert.Equal(t, f.UncompressedSize, uint64(len(b)) /*nolint:gosec*/)
				}
			})
		}
	}
}

func TestNewReader(t *testing.T) {
	t.Parallel()

	tables := []struct {
		name, file string
		size       int64
		err        error
	}{
		{
			name: testNoHeaderCompression,
			file: testT07z,
		},
		{
			name: testNoHeaderCompression,
			file: testT07z,
			size: -1,
			err:  sevenzip.ErrNegativeSize,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			f, err := os.Open(filepath.Join("testdata", table.file))
			if err != nil {
				t.Fatal(err)
			}

			defer func() {
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			}()

			size := table.size
			if size == 0 {
				info, err := f.Stat()
				if err != nil {
					t.Fatal(err)
				}

				size = info.Size()
			}

			r, err := sevenzip.NewReader(f, size)
			if table.err == nil {
				require.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, table.err)

				return
			}

			if err := extractArchive(t, r, -1, crc32.NewIEEE(), iotest.OneByteReader, true); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFS(t *testing.T) {
	t.Parallel()

	r, err := sevenzip.OpenReader(filepath.Join("testdata", "lzma1900.7z"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() {
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
	}()

	if err := fstest.TestFS(r, "Asm/arm/7zCrcOpt.asm", "bin/x64/7zr.exe"); err != nil {
		t.Fatal(err)
	}
}

// checkEncryptedError asserts that err is a [sevenzip.ReadError] flagged as
// encrypted. It always returns nil so callers can continue after the
// assertion has recorded any failure.
func checkEncryptedError(tb testing.TB, err error) error {
	tb.Helper()

	var e *sevenzip.ReadError
	if assert.ErrorAs(tb, err, &e) {
		assert.True(tb, e.Encrypted)
	}

	return nil
}

// TestBraRead is a separate test as the example archive cannot be added to
// the existing test cases in TestOpenReader as it triggers an error in the
// LZMA library which is unrelated to the bug that it is a test case for.
// The archive is encrypted and no password is supplied so reading the file
// must report an error instead of silently returning empty content; the test
// also ensures the failure is reported promptly and never hangs.
func TestBraRead(t *testing.T) {
	t.Parallel()

	eg := new(errgroup.Group)

	//nolint:wrapcheck
	eg.Go(func() (err error) {
		r, err := sevenzip.OpenReader(filepath.Join("testdata", "pr472.7z"))
		if err != nil {
			return err
		}

		defer func() {
			err = errors.Join(err, r.Close())
		}()

		file, err := r.Open("Plug 1.2/Plug 1.2.exe")
		if err != nil {
			return checkEncryptedError(t, err)
		}

		defer func() {
			err = errors.Join(err, file.Close())
		}()

		b, rerr := io.ReadAll(file)
		if rerr != nil {
			return checkEncryptedError(t, rerr)
		}

		// Reading an encrypted member without the password must never
		// present a successful but truncated result: a nil error is only
		// acceptable if the full member was returned.
		info, ierr := file.Stat()
		require.NoError(t, ierr)

		assert.Equal(t, info.Size(), int64(len(b))) //nolint:gosec

		return nil
	})

	done := make(chan error, 1)
	go func() {
		done <- eg.Wait()
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for reader to complete")
	}
}

func FuzzNewReaderWithPassword(f *testing.F) {
	b, err := os.ReadFile(filepath.Join("testdata", "copy.7z"))
	if err != nil {
		f.Fatal(err)
	}

	f.Add(b)

	// At this point we only care about preventing the code from panicking
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = sevenzip.NewReaderWithPassword(bytes.NewReader(data), int64(len(data)), "")
	})
}

func ExampleOpenReader() {
	r, err := sevenzip.OpenReader(filepath.Join("testdata", "multi.7z.001"))
	if err != nil {
		panic(err)
	}

	defer func() {
		if err := r.Close(); err != nil {
			panic(err)
		}
	}()

	for _, file := range r.File {
		fmt.Println(file.Name)
	}
	// Output: 01
	// 02
	// 03
	// 04
	// 05
	// 06
	// 07
	// 08
	// 09
	// 10
}

func benchmarkArchiveParallel(b *testing.B, file string) {
	b.Helper()

	for range b.N {
		r, err := sevenzip.OpenReader(filepath.Join("testdata", file))
		if err != nil {
			b.Fatal(err)
		}

		var once sync.Once

		f := func() {
			if err := r.Close(); err != nil {
				b.Fatal(err)
			}
		}

		defer once.Do(f)

		streams := make(map[int]struct{}, len(r.File))

		for _, f := range r.File {
			streams[f.Stream] = struct{}{}
		}

		eg := new(errgroup.Group)
		eg.SetLimit(runtime.NumCPU())

		for stream := range streams {
			eg.Go(func() error {
				return extractArchive(b, &r.Reader, stream, crc32.NewIEEE(), reader, true)
			})
		}

		if err := eg.Wait(); err != nil {
			b.Fatal(err)
		}

		once.Do(f)
	}
}

func benchmarkArchiveNaiveParallel(b *testing.B, file string, workers int) {
	b.Helper()

	for range b.N {
		r, err := sevenzip.OpenReader(filepath.Join("testdata", file))
		if err != nil {
			b.Fatal(err)
		}

		var once sync.Once

		f := func() {
			if err := r.Close(); err != nil {
				b.Fatal(err)
			}
		}

		defer once.Do(f)

		eg := new(errgroup.Group)
		eg.SetLimit(workers)

		for _, f := range r.File {
			eg.Go(func() (err error) {
				var rc io.ReadCloser

				rc, err = f.Open()
				if err != nil {
					return fmt.Errorf("error opening file: %w", err)
				}

				defer func() {
					err = errors.Join(err, rc.Close())
				}()

				return extractFile(b, rc, crc32.NewIEEE(), f)
			})
		}

		if err := eg.Wait(); err != nil {
			b.Fatal(err)
		}

		once.Do(f)
	}
}

func benchmarkArchive(b *testing.B, file, password string, optimised bool) {
	b.Helper()

	h := crc32.NewIEEE()

	for range b.N {
		r, err := sevenzip.OpenReaderWithPassword(filepath.Join("testdata", file), password)
		if err != nil {
			b.Fatal(err)
		}

		var once sync.Once

		f := func() {
			if err := r.Close(); err != nil {
				b.Fatal(err)
			}
		}

		defer once.Do(f)

		if err := extractArchive(b, &r.Reader, -1, h, reader, optimised); err != nil {
			b.Fatal(err)
		}

		once.Do(f)
	}
}

func BenchmarkAES7z(b *testing.B) {
	benchmarkArchive(b, "aes7z.7z", testPassword, true)
}

// benchmarkAES7zRepeatedRead measures repeated full reads of every member
// sharing the same key derivation so that the key cache is exercised. It is
// the workload guarded by the requirement that 20 consecutive full reads must
// stay within 1.3x of the previous implementation.
func benchmarkAES7zRepeatedRead(b *testing.B, file, password string) {
	b.Helper()

	// Aim for 20 full reads per iteration.
	inner := 20

	for range b.N {
		r, err := sevenzip.OpenReaderWithPassword(filepath.Join("testdata", file), password)
		if err != nil {
			b.Fatal(err)
		}

		for range inner {
			for _, f := range r.File {
				if f.FileHeader.FileInfo().IsDir() {
					continue
				}

				rc, err := f.Open()
				if err != nil {
					b.Fatal(err)
				}

				if _, err := io.Copy(io.Discard, rc); err != nil {
					b.Fatal(err)
				}

				if err := rc.Close(); err != nil {
					b.Fatal(err)
				}
			}
		}

		if err := r.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAES7zRepeatedRead(b *testing.B) {
	benchmarkAES7zRepeatedRead(b, "aes7z.7z", testPassword)
}

func BenchmarkAES7zRepeatedReadIssue75(b *testing.B) {
	benchmarkAES7zRepeatedRead(b, "7zcracker.7z", "876")
}

func BenchmarkBzip2(b *testing.B) {
	benchmarkArchive(b, "bzip2.7z", "", true)
}

func BenchmarkCopy(b *testing.B) {
	benchmarkArchive(b, "copy.7z", "", true)
}

func BenchmarkDeflate(b *testing.B) {
	benchmarkArchive(b, "deflate.7z", "", true)
}

func BenchmarkDelta(b *testing.B) {
	benchmarkArchive(b, "delta.7z", "", true)
}

func BenchmarkLZMA(b *testing.B) {
	benchmarkArchive(b, "lzma.7z", "", true)
}

func BenchmarkLZMA2(b *testing.B) {
	benchmarkArchive(b, "lzma2.7z", "", true)
}

func BenchmarkBCJ2(b *testing.B) {
	benchmarkArchive(b, "bcj2.7z", "", true)
}

func BenchmarkComplex(b *testing.B) {
	benchmarkArchive(b, "lzma1900.7z", "", true)
}

func BenchmarkLZ4(b *testing.B) {
	benchmarkArchive(b, "lz4.7z", "", true)
}

func BenchmarkBrotli(b *testing.B) {
	benchmarkArchive(b, "brotli.7z", "", true)
}

func BenchmarkZstandard(b *testing.B) {
	benchmarkArchive(b, "zstd.7z", "", true)
}

func BenchmarkNaiveReader(b *testing.B) {
	benchmarkArchive(b, "lzma1900.7z", "", false)
}

func BenchmarkOptimisedReader(b *testing.B) {
	benchmarkArchive(b, "lzma1900.7z", "", true)
}

func BenchmarkNaiveParallelReader(b *testing.B) {
	benchmarkArchiveNaiveParallel(b, "lzma1900.7z", runtime.NumCPU())
}

func BenchmarkNaiveSingleParallelReader(b *testing.B) {
	benchmarkArchiveNaiveParallel(b, "lzma1900.7z", 1)
}

func BenchmarkParallelReader(b *testing.B) {
	benchmarkArchiveParallel(b, "lzma1900.7z")
}

func BenchmarkBCJ(b *testing.B) {
	benchmarkArchive(b, "bcj.7z", "", true)
}

func BenchmarkPPC(b *testing.B) {
	benchmarkArchive(b, "ppc.7z", "", true)
}

func BenchmarkARM(b *testing.B) {
	benchmarkArchive(b, "arm.7z", "", true)
}

func BenchmarkSPARC(b *testing.B) {
	benchmarkArchive(b, "sparc.7z", "", true)
}

func BenchmarkARM64(b *testing.B) {
	benchmarkArchive(b, "arm64.7z", "", true)
}
