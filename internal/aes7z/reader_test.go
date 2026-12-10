package aes7z_test

import (
	"bytes"
	"crypto/aes"
	"io"
	"strconv"
	"testing"

	"github.com/bodgit/sevenzip/internal/aes7z"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// passwordSetter matches the Password method on the AES reader without
// importing the parent package (which would be circular).
type passwordSetter interface {
	Password(p string) error
}

func TestPassword(t *testing.T) {
	t.Parallel()

	tables := []struct {
		name    string
		cycles  byte
		wantErr error
	}{
		{
			name:   "low cycles (0)",
			cycles: 0,
		},
		{
			name:   "standard cycles (19)",
			cycles: 19,
		},
		{
			name:   "at cap (24)",
			cycles: 24,
		},
		{
			name:    "one above cap (25)",
			cycles:  25,
			wantErr: aes7z.ErrCyclesPowerTooLarge,
		},
		{
			name:    "high cycles (62)",
			cycles:  62,
			wantErr: aes7z.ErrCyclesPowerTooLarge,
		},
		{
			name:   "raw mode (0x3f, no hashing)",
			cycles: 0x3f,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			p := []byte{0x80 | table.cycles, 0x00, 0x00}
			rc, err := aes7z.NewReader(p, 0, []io.ReadCloser{io.NopCloser(bytes.NewReader(nil))})
			require.NoError(t, err)

			defer func() {
				require.NoError(t, rc.Close())
			}()

			ps, ok := rc.(passwordSetter)
			require.True(t, ok)

			err = ps.Password("password")

			if table.wantErr == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, table.wantErr)
			}
		})
	}
}

// TestPasswordDoesNotMutateProperties ensures key derivation treats the coder
// properties as read-only. The salt is a sub-slice of the properties, so
// writing the password into it would corrupt the IV and make a second open of
// the same member decrypt with the wrong initialisation vector.
func TestPasswordDoesNotMutateProperties(t *testing.T) {
	t.Parallel()

	// Properties with a 16-byte salt and 16-byte IV, then a password.
	// p[0] bit 7 contributes 1 to the salt length, bit 6 contributes 1 to
	// the IV length and p[1] supplies the remaining 15 for each.
	salt := bytes.Repeat([]byte{0xaa}, 16)
	iv := bytes.Repeat([]byte{0xbb}, 16)
	p := append([]byte{0xc0 | 19, 0xff}, salt...)
	p = append(p, iv...)
	original := bytes.Clone(p)

	ciphertext := bytes.Repeat([]byte{0xcc}, 64)

	newReader := func() io.ReadCloser {
		t.Helper()

		rc, err := aes7z.NewReader(p, 0, []io.ReadCloser{io.NopCloser(bytes.NewReader(ciphertext))})
		require.NoError(t, err)

		return rc
	}

	// Derive a key for one password and read through the returned reader,
	// then repeat. Both must use the same, unmodified properties.
	first := newReader()
	ps, ok := first.(passwordSetter)
	require.True(t, ok)
	require.NoError(t, ps.Password("password"))
	require.NoError(t, first.Close())

	assert.Equal(t, original, p)

	for i := range 8 {
		rc := newReader()

		ps, ok := rc.(passwordSetter)
		require.True(t, ok)

		pw := "password"
		if i%2 != 0 {
			// A different password, so the derivation runs again rather
			// than hitting the key cache.
			pw += strconv.Itoa(i)
		}

		require.NoError(t, ps.Password(pw))

		n, err := rc.Read(make([]byte, (i+1)*aes.BlockSize))
		require.NoError(t, err)
		assert.Positive(t, n)

		require.NoError(t, rc.Close())

		assert.Equal(t, original, p, "properties mutated after read %d", i)
	}
}
