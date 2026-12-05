//go:build !windows

package daemon

import "errors"

func launchInstaller(string) error {
	return errors.New("nesta plataforma atualize pelo gerenciador de pacotes/loja")
}
