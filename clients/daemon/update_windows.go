package daemon

import (
	"os/exec"
	"syscall"
)

// launchInstaller executa o instalador NSIS em modo silencioso, desacoplado do
// serviço (o instalador para e reinstala o próprio serviço).
func launchInstaller(path string) error {
	cmd := exec.Command(path, "/S", "/UPDATE")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000008 | 0x00000200} // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
	return cmd.Start()
}
