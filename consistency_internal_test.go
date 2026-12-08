package sevenzip

import (
	"io"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These archives carry contradictory stream descriptions. Both the plaintext
// and encoded header variants must be rejected while the archive is being
// opened, before the caller can obtain a member list or read member data.
//
//nolint:gochecknoglobals
var inconsistentArchives = []string{
	"inconsistent_bad_bindpair.7z",
	"inconsistent_bad_bindpair_encoded.7z",
	"inconsistent_multi_output.7z",
	"inconsistent_multi_output_encoded.7z",
	"inconsistent_orphan_pack.7z",
	"inconsistent_orphan_pack_encoded.7z",
	"inconsistent_extra_file.7z",
	"inconsistent_extra_file_encoded.7z",
}

func TestRejectInconsistentStreams(t *testing.T) {
	t.Parallel()

	for _, name := range inconsistentArchives {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r, err := OpenReader(filepath.Join("testdata", name))
			if err == nil {
				require.NoError(t, r.Close())
				t.Fatalf("archive %s opened despite inconsistent streams", name)
			}

			assert.ErrorIs(t, err, ErrInconsistentStreams)
			assert.Nil(t, r, "no reader must be returned for an invalid archive")
		})
	}
}

// The same stream descriptions, when self-consistent, must open and expose the
// original member content through both header encodings.
//
//nolint:gochecknoglobals
var consistentArchives = []string{
	"consistent_plain.7z",
	"consistent_encoded.7z",
}

func TestAcceptConsistentStreams(t *testing.T) {
	t.Parallel()

	for _, name := range consistentArchives {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r, err := OpenReader(filepath.Join("testdata", name))
			require.NoError(t, err)

			defer func() {
				require.NoError(t, r.Close())
			}()

			require.Len(t, r.File, 1)

			rc, err := r.File[0].Open()
			require.NoError(t, err)

			data, err := io.ReadAll(rc)
			require.NoError(t, err)
			require.NoError(t, rc.Close())
			assert.Equal(t, "bar\n", string(data))
		})
	}
}
