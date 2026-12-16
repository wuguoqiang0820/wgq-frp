package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"frpdeck/internal/sshx"
)

// Every command that logs in over SSH takes a private key the same way. The
// file can be anything a cloud vendor, ssh-keygen or openssl writes: the .pem
// of AWS and the Chinese clouds (PKCS#1), an OpenSSH key, or PKCS#8, each
// plain or encrypted. See the sshx package for what is read.

// keyPassEnv names the environment variable that holds the passphrase of an
// encrypted private key, for scripts and agents that should not put it on a
// command line where the process list shows it.
const keyPassEnv = "FRPDECK_SSH_KEY_PASS"

// keyFileFlags registers the path of a private key file under two names, so
// that it is spelled like the other flags of the command: --key-file, and
// --ssh-key-file. The last one on the line wins.
func keyFileFlags(fs *flag.FlagSet, path *string) {
	fs.StringVar(path, "key-file", "", "SSH private key file: a cloud vendor's .pem (PKCS#1), OpenSSH or PKCS#8, RSA / ECDSA / Ed25519, plain or encrypted; \"~\" is expanded. --ssh-key-file is the same flag")
	fs.StringVar(path, "ssh-key-file", "", "Same as --key-file")
}

// keyPassFlags registers the passphrase of that key as --key-pass and
// --ssh-key-pass. Both default to $FRPDECK_SSH_KEY_PASS; a key that is not
// encrypted ignores it.
func keyPassFlags(fs *flag.FlagSet, pass *string) {
	env := os.Getenv(keyPassEnv)
	fs.StringVar(pass, "key-pass", env, "Passphrase of an encrypted private key (default $"+keyPassEnv+"); ignored by a key that is not encrypted. --ssh-key-pass is the same flag")
	fs.StringVar(pass, "ssh-key-pass", env, "Same as --key-pass")
}

// useKeyFile reads the private key file into set, which puts it where the
// command keeps key content. It returns the exit code of a failure, or 0.
func useKeyFile(opts GlobalOpts, path string, set func(string)) int {
	if path == "" {
		return ExitOK
	}
	key, err := sshx.ReadKeyFile(path)
	if err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	set(key)
	return ExitOK
}

// codeForKey is the exit code for a private key that cannot be used: the wrong
// file or a damaged one is a usage error, a passphrase that is missing or
// wrong an authentication error.
func codeForKey(err error) int {
	if errors.Is(err, sshx.ErrKeyUnusable) {
		return ExitUsage
	}
	return ExitAuth
}

// keyError says, for the command line, which file a key error is about and
// where the passphrase of an encrypted key goes. The error itself says what is
// wrong with the key. Any other error is returned as it is.
func keyError(err error, path string) error {
	if !sshx.IsKeyError(err) {
		return err
	}
	var b strings.Builder
	if path != "" && path != "-" {
		fmt.Fprintf(&b, "私钥文件 %s：", path)
	}
	b.WriteString(err.Error())
	if errors.Is(err, sshx.ErrKeyPassphraseRequired) {
		fmt.Fprintf(&b, "；用 --key-pass 给出，或设置环境变量 %s", keyPassEnv)
	}
	return described{msg: b.String(), err: err}
}

// described carries another error's identity under a message of its own.
type described struct {
	msg string
	err error
}

func (d described) Error() string { return d.msg }

func (d described) Unwrap() error { return d.err }

// cmdServerKeyInfo says what a private key file is and whether it can be used
// to log in: its format, key type, fingerprint and the public key line the
// target machine's authorized_keys needs. It does not connect anywhere.
func cmdServerKeyInfo(opts GlobalOpts, args []string) int {
	fs := newFlagSet("server key-info")
	var path, pass string
	keyFileFlags(fs, &path)
	keyPassFlags(fs, &pass)
	pos, err := parseFlagsMixed(fs, args)
	if err != nil || len(pos) > 1 || (len(pos) == 0) == (path == "") {
		return emitErr(opts, ExitUsage, "用法: frpdeck server key-info <私钥文件> [--key-pass <口令>]   （路径也可用 --key-file 给出；- 表示从标准输入读取）")
	}
	if len(pos) == 1 {
		path = pos[0]
	}
	var key string
	if path == "-" {
		var data []byte
		if data, err = io.ReadAll(os.Stdin); err == nil {
			key = string(data)
		}
	} else {
		key, err = sshx.ReadKeyFile(path)
	}
	if err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	info, err := sshx.InspectKey(key, pass)
	if err != nil {
		code := codeForKey(err)
		if opts.JSON {
			return emitErrWith(opts, code, keyError(err, path), map[string]any{"info": info})
		}
		// What the file is is still worth saying: an encrypted OpenSSH key
		// tells its type and fingerprint before it is unlocked.
		fmt.Fprintln(stderr, "error: "+keyError(err, path).Error())
		if info.Format != "" {
			fmt.Fprint(stderr, formatKeyFacts(info))
		}
		return code
	}
	return emitOK(opts, info, formatKeyInfo(info))
}

// formatKeyFacts names a key that could not be used, as far as its file tells.
func formatKeyFacts(info sshx.KeyInfo) string {
	if info.Fingerprint != "" {
		return fmt.Sprintf("  它是 %s，%s 格式，已加密，指纹 %s\n", info.Label(), info.FormatLabel(), info.Fingerprint)
	}
	return fmt.Sprintf("  它是一把 %s 格式的私钥，已加密\n", info.FormatLabel())
}

// formatKeyInfo renders what a key is for a person, ending with the line that
// goes into authorized_keys.
func formatKeyInfo(info sshx.KeyInfo) string {
	var b strings.Builder
	lock := "未加密"
	if info.Encrypted {
		lock = "已加密"
	}
	fmt.Fprintf(&b, "私钥可用：%s，%s（%s）\n", info.Label(), lock, info.FormatLabel())
	fmt.Fprintf(&b, "  指纹: %s\n", info.Fingerprint)
	if info.Comment != "" {
		fmt.Fprintf(&b, "  注释: %s\n", info.Comment)
	}
	fmt.Fprintf(&b, "  公钥: %s\n", info.PublicKey)
	b.WriteString("把上面的公钥一行加入目标机 ~/.ssh/authorized_keys，即可用它登录。\n")
	return b.String()
}
