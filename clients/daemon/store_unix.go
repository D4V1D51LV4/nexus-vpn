//go:build !windows

package daemon

import (
	"errors"
	"os"
	"path/filepath"
)

// DataDir: /var/lib/nexus-vpn (0700, root).
func DataDir() (string, error) {
	dir := os.Getenv("NEXUS_DATA_DIR")
	if dir == "" {
		dir = "/var/lib/nexus-vpn"
	}
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o700); err != nil {
		return "", err
	}
	return dir, os.Chmod(dir, 0o700)
}

// FileStore grava o estado com permissão 0600 (somente root).
type FileStore struct{ Path string }

func (s FileStore) Load() ([]byte, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

func (s FileStore) Save(b []byte) error {
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}
