//go:build windows

package deploy

import (
	"context"
	"errors"

	"frpdeck/internal/sshx"
)

func runLocalShell(ctx context.Context, stdin string, name string, args ...string) (sshx.Result, error) {
	return sshx.Result{}, errors.New("本机 Linux 服务端部署仅支持 Linux，Windows 请通过 SSH 部署到远程 Linux 服务器")
}
