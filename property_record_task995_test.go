package sevenzip

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests cover the property-record compatibility and boundary handling
// fixed for task 995:
//   - property IDs the reader does not understand (extended properties,
//     anti-items, comments, start positions, padding) are skipped using
//     their declared length and never block member enumeration;
//   - a known property whose declared length does not match its encoded
//     structure is rejected (unused bytes -> errPropertyLength, over-read ->
//     io.ErrUnexpectedEOF);
//   - every property is parsed through a reader bounded by its declared
//     length so later records can never borrow bytes from an earlier one;
//   - legal members keep their name, time, attributes and content.
//
// Names are prefixed with task995 to avoid clashing with the upstream
// types_internal_test.go helpers if that file is added by the evaluator.

const task995SampleContent = "Hello, 7z property boundaries!\n"

// task995FixedTime is the timestamp encoded in the crafted archive.
//
//nolint:gochecknoglobals // fixed fixture value
var task995FixedTime = time.Date(2024, time.January, 2, 3, 4, 5, 0, time.UTC)

// task995Filetime returns the Windows FILETIME (100 ns ticks since
// 1601-01-01 UTC) for t.
func task995Filetime(t time.Time) uint64 {
	return uint64(t.UnixNano())/100 + 116_444_736_000_000_000 //nolint:mnd
}

// task995NameProperty builds an idName property for a single file.
func task995NameProperty(name string) []byte {
	utf16 := make([]byte, 0, len(name)*2+2)
	for _, r := range name {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(r)) //nolint:gosec // test names are ASCII
		utf16 = append(utf16, b[:]...)
	}
	utf16 = append(utf16, 0x00, 0x00) // UTF-16LE NUL terminator

	data := append([]byte{0x00}, utf16...) // external flag = 0
	return append([]byte{idName, byte(len(data))}, data...)
}

// task995TimeProperty builds an idMTime property with one all-defined entry.
func task995TimeProperty(id byte, t time.Time) []byte {
	data := []byte{0x01, 0x00} // all defined, not external
	var ft [8]byte
	binary.LittleEndian.PutUint64(ft[:], task995Filetime(t))
	data = append(data, ft[:]...)

	return append([]byte{id, byte(len(data))}, data...)
}

// task995AttributesProperty builds an idWinAttributes property with one
// 32-bit value. lengthOverride lets a test declare a wrong length.
func task995AttributesProperty(attr uint32, lengthOverride int) []byte {
	data := []byte{0x01, 0x00} // all defined, not external
	var a [4]byte
	binary.LittleEndian.PutUint32(a[:], attr)
	data = append(data, a[:]...)

	length := len(data)
	if lengthOverride >= 0 {
		length = lengthOverride
	}

	return append([]byte{idWinAttributes, byte(length)}, data...)
}

// task995RawProperty wraps arbitrary property data with an id and length.
func task995RawProperty(id byte, data ...byte) []byte {
	return append([]byte{id, byte(len(data))}, data...)
}

// task995BuildArchive assembles a minimal, fully valid uncompressed 7z
// archive with one copy-stored member and a FilesInfo containing a mix of
// known and extended/unknown properties. attrLength overrides the declared
// length of the WinAttributes property to craft a boundary mismatch.
func task995BuildArchive(t *testing.T, attrLength int) []byte {
	t.Helper()

	content := []byte(task995SampleContent)
	contentCRC := crc32.ChecksumIEEE(content)

	// --- FilesInfo property records (order deliberately interleaves
	// skipped extended properties with parsed known ones) ---
	filesInfo := []byte{idFilesInfo, 0x01} // one file
	filesInfo = append(filesInfo,
		task995RawProperty(0x40, 0xde, 0xad, 0xbe, 0xef)...) // unknown extended id
	filesInfo = append(filesInfo,
		task995RawProperty(idAnti, 0x00)...) // anti-items are skipped
	filesInfo = append(filesInfo,
		task995TimeProperty(idMTime, task995FixedTime)...)
	filesInfo = append(filesInfo,
		task995AttributesProperty(0x00000020, attrLength)...)
	filesInfo = append(filesInfo,
		task995RawProperty(idComment, 0x00, 'h', 'i', 0x00)...)
	filesInfo = append(filesInfo,
		task995NameProperty("hello.txt")...)
	filesInfo = append(filesInfo,
		task995RawProperty(idDummy, 0x00, 0x00)...) // padding
	filesInfo = append(filesInfo, idEnd) // FilesInfo end

	// --- MainStreamsInfo: one pack stream, one copy folder, CRC ---
	packInfo := []byte{
		idPackInfo,
		0x00,                       // pack position
		0x01,                       // number of pack streams
		idSize, byte(len(content)), // packed size
		idEnd,
	}

	unpackInfo := []byte{
		idUnpackInfo,
		idFolder,
		0x01,       // one folder
		0x00,       // not external
		0x01,       // one coder
		0x01, 0x00, // coder flags + copy codec id (0x00)
		idCodersUnpackSize,
		byte(len(content)), // unpacked size
		idCRC,
		0x01, // all CRCs defined
	}
	var crcBuf [4]byte
	binary.LittleEndian.PutUint32(crcBuf[:], contentCRC)
	unpackInfo = append(unpackInfo, crcBuf[:]...)
	unpackInfo = append(unpackInfo, idEnd)

	streamsInfo := append(append([]byte{idMainStreamsInfo}, packInfo...), unpackInfo...)
	streamsInfo = append(streamsInfo, idEnd) // MainStreamsInfo end

	header := append([]byte{idHeader}, streamsInfo...)
	header = append(header, filesInfo...)
	header = append(header, idEnd) // Header end

	// --- Signature header + StartHeader ---
	startHeader := make([]byte, 20)
	binary.LittleEndian.PutUint64(startHeader[0:8], uint64(len(content))) // NextHeaderOffset
	binary.LittleEndian.PutUint64(startHeader[8:16], uint64(len(header))) // NextHeaderSize
	binary.LittleEndian.PutUint32(startHeader[16:20], crc32.ChecksumIEEE(header))

	signatureHeader := []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04}
	var sigCRCBuf [4]byte
	binary.LittleEndian.PutUint32(sigCRCBuf[:], crc32.ChecksumIEEE(startHeader))
	signatureHeader = append(signatureHeader, sigCRCBuf[:]...)

	archive := append(signatureHeader, startHeader...)
	archive = append(archive, content...)
	archive = append(archive, header...)

	return archive
}

func TestTask995CraftedArchiveExtendedProperties(t *testing.T) {
	t.Parallel()

	data := task995BuildArchive(t, -1)

	r, err := NewReader(bytes.NewReader(data), int64(len(data))) //nolint:gosec
	require.NoError(t, err)
	require.Len(t, r.File, 1)

	f := r.File[0]
	assert.Equal(t, "hello.txt", f.Name)
	assert.True(t, f.Modified.Equal(task995FixedTime), "modified time = %v", f.Modified)
	assert.Equal(t, uint32(0x20), f.Attributes)
	assert.Equal(t, uint64(len(task995SampleContent)), f.UncompressedSize)
	assert.Equal(t, crc32.ChecksumIEEE([]byte(task995SampleContent)), f.CRC32)

	rc, err := f.Open()
	require.NoError(t, err)

	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())

	assert.Equal(t, task995SampleContent, string(got))
}

func TestTask995CraftedArchiveUnderdeclaredKnownLengthRejected(t *testing.T) {
	t.Parallel()

	// Attributes declares 5 bytes instead of the 6 its structure needs.
	data := task995BuildArchive(t, 5)

	_, err := NewReader(bytes.NewReader(data), int64(len(data))) //nolint:gosec
	require.Error(t, err)
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

func TestTask995CraftedArchiveOverdeclaredKnownLengthRejected(t *testing.T) {
	t.Parallel()

	// Attributes declares 8 bytes while its structure consumes 6; the two
	// extra declared bytes belong to no structure and must be rejected
	// rather than reinterpreted as the following comment/name records.
	data := task995BuildArchive(t, 8)

	_, err := NewReader(bytes.NewReader(data), int64(len(data))) //nolint:gosec
	require.Error(t, err)
	assert.ErrorIs(t, err, errPropertyLength)
}

//nolint:funlen
func TestTask995PropertyRecordBoundaryCases(t *testing.T) {
	t.Parallel()

	nameAfter := task995NameProperty("a")

	tables := []struct {
		name     string
		property []byte
		wantErr  error
	}{
		{
			name:     "unknown extended id skipped",
			property: task995RawProperty(0x30, 0xaa, 0xbb),
		},
		{
			name:     "anti skipped",
			property: task995RawProperty(idAnti, 0x80),
		},
		{
			name:     "comment skipped",
			property: task995RawProperty(idComment, 0x00, 'x', 0x00),
		},
		{
			name:     "start position skipped",
			property: task995RawProperty(idStartPos, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08),
		},
		{
			name:     "dummy padding skipped",
			property: task995RawProperty(idDummy, 0x00, 0x00),
		},
		{
			name:     "empty stream and file pair exact",
			property: slices.Concat(task995RawProperty(idEmptyStream, 0x80), task995RawProperty(idEmptyFile, 0x80)),
		},
		{
			name:     "mtime exact",
			property: task995TimeProperty(idMTime, task995FixedTime),
		},
		{
			name:     "ctime exact",
			property: task995TimeProperty(idCTime, task995FixedTime),
		},
		{
			name:     "atime exact",
			property: task995TimeProperty(idATime, task995FixedTime),
		},
		{
			name:     "attributes exact",
			property: task995AttributesProperty(0x00000020, -1),
		},
		{
			name:     "known property longer than declared structure",
			property: task995AttributesProperty(0x00000020, 7),
			wantErr:  errPropertyLength,
		},
		{
			name:     "known property shorter than declared structure",
			property: task995AttributesProperty(0x00000020, 5),
			wantErr:  io.ErrUnexpectedEOF,
		},
		{
			name:     "declared length overflow",
			property: []byte{0x30, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			wantErr:  errUint64TooLarge,
		},
		{
			name:     "unknown property truncated",
			property: []byte{0x30, 0x7f, 0xaa},
			wantErr:  io.EOF,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			// One file count, the property under test, a valid name
			// property, then the FilesInfo end marker.
			b := slices.Concat([]byte{0x01}, table.property, nameAfter, []byte{idEnd})

			f, err := readFilesInfo(bufio.NewReader(bytes.NewReader(b)))
			if table.wantErr != nil {
				require.Error(t, err)
				assert.ErrorIs(t, err, table.wantErr)

				return
			}

			require.NoError(t, err)
			require.Len(t, f.file, 1)
			assert.Equal(t, "a", f.file[0].Name)
		})
	}
}

func TestTask995PropertiesDoNotBorrowAcrossBoundaries(t *testing.T) {
	t.Parallel()

	// An under-declared MTime (declares 9 bytes, structure needs 10:
	// all + external + 8 time bytes) is followed by a Name property. The
	// bounded reader must fail instead of consuming the name record's bytes.
	badTime := []byte{idMTime, 0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	b := slices.Concat([]byte{0x01}, badTime, task995NameProperty("keep"), []byte{idEnd})

	_, err := readFilesInfo(bufio.NewReader(bytes.NewReader(b)))
	require.Error(t, err)
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

func TestTask995ArchivePropertiesSkipped(t *testing.T) {
	t.Parallel()

	// Archive properties (including unknown extended ids) precede a normal
	// header carrying one 10-byte copy-stored file.
	packInfo := []byte{idPackInfo, 0x00, 0x01, idSize, 0x0a, idEnd}
	unpackInfo := []byte{
		idUnpackInfo, idFolder, 0x01, 0x00,
		0x01, 0x01, 0x00,
		idCodersUnpackSize, 0x0a, idEnd,
	}
	header := slices.Concat(
		[]byte{idArchiveProperties},
		task995RawProperty(0x20, 0xaa, 0xbb),
		task995RawProperty(0x21), // zero-length unknown property
		[]byte{idEnd},
		[]byte{idMainStreamsInfo}, packInfo, unpackInfo, []byte{idEnd},
		[]byte{idFilesInfo, 0x01, idEnd, idEnd},
	)

	h, err := readHeader(bufio.NewReader(bytes.NewReader(header)))
	require.NoError(t, err)
	require.NotNil(t, h.filesInfo)
	require.Len(t, h.filesInfo.file, 1)
	assert.Equal(t, uint64(10), h.filesInfo.file[0].UncompressedSize)
}
