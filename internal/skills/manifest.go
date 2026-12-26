// Package skills installs release-pinned text files in the sandbox's skill tree.
package skills

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"unicode/utf8"
)

type File struct {
	Path     string  `json:"path"`
	Previous *string `json:"previous_sha256"`
	Content  *string `json:"content"`
}

func Digest(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

func ValidHash(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == 2*sha256.Size && err == nil && strings.ToLower(s) == s
}

func Parse(raw string) ([]File, error) {
	var m struct {
		Files []File `json:"files"`
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	invalid := errors.New("invalid skill manifest")
	if !utf8.ValidString(raw) || dec.Decode(&m) != nil || strings.TrimSpace(raw[dec.InputOffset():]) != "" || len(m.Files) == 0 {
		return nil, invalid
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if !fs.ValidPath(f.Path) || f.Path == "." || strings.ContainsAny(f.Path, "\\\x00\r\n") || seen[f.Path] || f.Content == nil || strings.ContainsRune(*f.Content, 0) || f.Previous == nil || (*f.Previous != "" && !ValidHash(*f.Previous)) {
			return nil, invalid
		}
		seen[f.Path] = true
	}
	return m.Files, nil
}
