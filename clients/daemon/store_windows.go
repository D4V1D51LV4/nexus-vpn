//go:build windows

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SDDL do diretório de dados: somente SYSTEM e Administradores.
const dataDirSDDL = "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// DataDir devolve C:\ProgramData\NEXUS VPN, criando-o com ACL restrita.
func DataDir() (string, error) {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	dir := filepath.Join(base, "NEXUS VPN")
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o700); err != nil {
		return "", err
	}
	sd, err := windows.SecurityDescriptorFromString(dataDirSDDL)
	if err == nil {
		dacl, _, _ := sd.DACL()
		_ = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	}
	return dir, nil
}

// DPAPIStore cifra o estado com DPAPI (escopo da máquina) — só SYSTEM/Admins leem o arquivo.
type DPAPIStore struct{ Path string }

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

var entropy = []byte("NEXUS-VPN-state-v1")

func (s DPAPIStore) Load() ([]byte, error) {
	enc, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blob(enc), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func (s DPAPIStore) Save(b []byte) error {
	var out windows.DataBlob
	if err := windows.CryptProtectData(blob(b), windows.StringToUTF16Ptr("NEXUS VPN"), blob(entropy), 0, nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN|windows.CRYPTPROTECT_LOCAL_MACHINE, &out); err != nil {
		return err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, unsafe.Slice(out.Data, out.Size), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}
