// Package adminweb embute o painel administrativo (HTML/JS estático, sem dependências externas).
package adminweb

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed static
var files embed.FS

func Handler() http.Handler {
	sub, _ := fs.Sub(files, "static")
	return http.FileServer(http.FS(sub))
}
