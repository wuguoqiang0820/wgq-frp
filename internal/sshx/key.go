package sshx

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Why a private key file cannot be used. An error from this file wraps one of
// them, after a message that says what the file is and what to do about it.
// None of them ever quotes the key material.
var (
	// ErrKeyUnusable: not a private key this program can read. The wrong file
	// (a public key, a certificate), a damaged one, or an unsupported format.
	ErrKeyUnusable = errors.New("SSH 私钥无法使用")
	// ErrKeyPassphraseRequired: the key is encrypted and no passphrase came with it.
	ErrKeyPassphraseRequired = errors.New("SSH 私钥已加密，需要私钥口令 (passphrase)")
	// ErrKeyPassphraseWrong: the passphrase did not decrypt the key.
	ErrKeyPassphraseWrong = errors.New("SSH 私钥口令错误")
)

// IsKeyError reports whether err is about a private key file: one of the
// ErrKey* errors, possibly wrapped.
func IsKeyError(err error) bool {
	return errors.Is(err, ErrKeyUnusable) ||
		errors.Is(err, ErrKeyPassphraseRequired) ||
		errors.Is(err, ErrKeyPassphraseWrong)
}

// KeyInfo says what a private key is, without any of the key itself.
type KeyInfo struct {
	// Format is the family of the file: openssh, pkcs1 (RSA PRIVATE KEY),
	// sec1 (EC PRIVATE KEY) or pkcs8 (PRIVATE KEY, plain or ENCRYPTED).
	Format      string `json:"format"`
	Encrypted   bool   `json:"encrypted"`
	Algorithm   string `json:"algorithm,omitempty"` // ssh key type: ssh-rsa, ssh-ed25519, ecdsa-sha2-nistp256 ...
	Bits        int    `json:"bits,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"` // SHA256:...
	Comment     string `json:"comment,omitempty"`
	PublicKey   string `json:"publicKey,omitempty"` // the line to put in authorized_keys
}

// MarshalJSON adds the two names for people to what the key is, so that a form
// or an agent is shown the same "RSA 2048" and "PEM (PKCS#1)" as the command
// line, from one place.
func (k KeyInfo) MarshalJSON() ([]byte, error) {
	type plain KeyInfo
	return json.Marshal(struct {
		plain
		Label       string `json:"label,omitempty"`
		FormatLabel string `json:"formatLabel,omitempty"`
	}{plain(k), k.Label(), k.FormatLabel()})
}

// Label names the key type for people: "RSA 2048", "Ed25519", "ECDSA P-256".
func (k KeyInfo) Label() string {
	switch {
	case k.Algorithm == ssh.KeyAlgoRSA && k.Bits > 0:
		return fmt.Sprintf("RSA %d", k.Bits)
	case k.Algorithm == ssh.KeyAlgoRSA:
		return "RSA"
	case k.Algorithm == ssh.KeyAlgoED25519:
		return "Ed25519"
	case k.Algorithm == ssh.KeyAlgoSKED25519:
		return "Ed25519-SK"
	case strings.HasPrefix(k.Algorithm, "ecdsa-sha2-nistp"):
		return "ECDSA P-" + strings.TrimPrefix(k.Algorithm, "ecdsa-sha2-nistp")
	case k.Algorithm != "":
		return k.Algorithm
	case k.Format != "":
		return "私钥"
	}
	return "未知"
}

// FormatLabel names the file format for people.
func (k KeyInfo) FormatLabel() string {
	switch k.Format {
	case "openssh":
		return "OpenSSH"
	case "pkcs1":
		return "PEM (PKCS#1)"
	case "sec1":
		return "PEM (SEC1)"
	case "pkcs8":
		if k.Encrypted {
			return "PKCS#8"
		}
		return "PEM (PKCS#8)"
	}
	return "未识别"
}

// ParseKey returns the signer of a private key file: any PEM or OpenSSH format
// for RSA, ECDSA or Ed25519, plain or encrypted. passphrase unlocks an
// encrypted key; for one that is not encrypted it is ignored.
func ParseKey(key, passphrase string) (ssh.Signer, error) {
	signer, _, err := openKey(key, passphrase)
	return signer, err
}

// InspectKey says what a private key file is. It does not have to be usable
// for that: an encrypted key without its passphrase still tells its format
// and, where the format embeds the public key (OpenSSH), its type and
// fingerprint. The error then says what is missing.
func InspectKey(key, passphrase string) (KeyInfo, error) {
	_, info, err := openKey(key, passphrase)
	return info, err
}

// ReadKeyFile reads a private key file for the command line. "~/..." is
// expanded, so the path also works quoted, and a file that cannot be read is
// reported in terms of that file.
func ReadKeyFile(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "~" || strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, strings.TrimPrefix(path, "~"))
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			return "", fmt.Errorf("私钥文件 %s 不存在", path)
		case errors.Is(err, os.ErrPermission):
			return "", fmt.Errorf("没有权限读取私钥文件 %s", path)
		case strings.HasSuffix(err.Error(), "is a directory"):
			return "", fmt.Errorf("私钥路径 %s 是一个目录，请指定私钥文件", path)
		}
		return "", fmt.Errorf("读取私钥文件 %s 失败: %v", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return "", fmt.Errorf("私钥文件 %s 是空的", path)
	}
	return string(data), nil
}

// keyBlockFormats maps the PEM block types that hold a private key to the
// format reported in KeyInfo.
var keyBlockFormats = map[string]string{
	"OPENSSH PRIVATE KEY":   "openssh",
	"RSA PRIVATE KEY":       "pkcs1",
	"EC PRIVATE KEY":        "sec1",
	"PRIVATE KEY":           "pkcs8",
	"ENCRYPTED PRIVATE KEY": "pkcs8",
}

func openKey(key, passphrase string) (ssh.Signer, KeyInfo, error) {
	text := normalizeKeyText(key)
	if text == "" {
		return nil, KeyInfo{}, fmt.Errorf("%w：内容为空", ErrKeyUnusable)
	}
	rest := []byte(text)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "DSA PRIVATE KEY" {
			return nil, KeyInfo{}, fmt.Errorf("%w：DSA 私钥不受支持（现代 OpenSSH 已移除 DSA），请换用 RSA / ECDSA / Ed25519 密钥", ErrKeyUnusable)
		}
		format, ok := keyBlockFormats[block.Type]
		if !ok {
			// A certificate may sit above the key in the same file; what is
			// not a private key is passed over.
			continue
		}
		return keyFromBlock(block, format, passphrase)
	}
	return nil, KeyInfo{}, notAKeyError(text)
}

// keyFromBlock parses one private key PEM block. An encrypted key reports as
// much as its format tells before the passphrase is asked for, and only then
// is anything decrypted.
func keyFromBlock(block *pem.Block, format, passphrase string) (ssh.Signer, KeyInfo, error) {
	info := KeyInfo{Format: format}
	encoded := pem.EncodeToMemory(block)

	switch block.Type {
	case "ENCRYPTED PRIVATE KEY":
		// PKCS#8 with a passphrase, what openssl writes for an encrypted key.
		info.Encrypted = true
		if passphrase == "" {
			return nil, info, ErrKeyPassphraseRequired
		}
		der, err := decryptPKCS8(block.Bytes, passphrase)
		if err != nil {
			if errors.Is(err, errPassphrase) {
				return nil, info, ErrKeyPassphraseWrong
			}
			return nil, info, fmt.Errorf("%w：%v", ErrKeyUnusable, err)
		}
		raw, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			// Decrypted to something that is not a key: the padding check
			// misses a few wrong passphrases, the structure does not.
			return nil, info, ErrKeyPassphraseWrong
		}
		return finishKey(raw, info, "")

	case "PRIVATE KEY":
		raw, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, info, parseFailed(info, err)
		}
		return finishKey(raw, info, "")

	case "OPENSSH PRIVATE KEY":
		raw, err := ssh.ParseRawPrivateKey(encoded)
		if err == nil {
			return finishKey(raw, info, openSSHComment(block.Bytes))
		}
		var missing *ssh.PassphraseMissingError
		if !errors.As(err, &missing) {
			return nil, info, parseFailed(info, err)
		}
		// This format keeps a copy of the public key outside the encrypted
		// part, so the key can be named without its passphrase.
		info.Encrypted = true
		if missing.PublicKey != nil {
			fillFromPublic(&info, missing.PublicKey)
		}
		if passphrase == "" {
			return nil, info, ErrKeyPassphraseRequired
		}
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase(encoded, []byte(passphrase))
		if err != nil {
			return nil, info, decryptFailed(err)
		}
		return finishKey(raw, info, "")
	}

	// RSA PRIVATE KEY and EC PRIVATE KEY: classic PEM, the format of the .pem
	// files cloud vendors hand out. Where they are encrypted, it is by the
	// DEK-Info header of RFC 1421.
	info.Encrypted = strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") || block.Headers["DEK-Info"] != ""
	if info.Encrypted {
		if passphrase == "" {
			return nil, info, ErrKeyPassphraseRequired
		}
		raw, err := ssh.ParseRawPrivateKeyWithPassphrase(encoded, []byte(passphrase))
		if err != nil {
			return nil, info, decryptFailed(err)
		}
		return finishKey(raw, info, "")
	}
	raw, err := ssh.ParseRawPrivateKey(encoded)
	if err != nil {
		return nil, info, parseFailed(info, err)
	}
	return finishKey(raw, info, "")
}

func finishKey(raw any, info KeyInfo, comment string) (ssh.Signer, KeyInfo, error) {
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, info, fmt.Errorf("%w：%v", ErrKeyUnusable, err)
	}
	fillFromPublic(&info, signer.PublicKey())
	info.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	info.Comment = comment
	return signer, info, nil
}

func fillFromPublic(info *KeyInfo, pub ssh.PublicKey) {
	info.Algorithm = pub.Type()
	info.Fingerprint = ssh.FingerprintSHA256(pub)
	info.Bits = keyBits(pub)
	if info.PublicKey == "" {
		info.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	}
}

func keyBits(pub ssh.PublicKey) int {
	if c, ok := pub.(ssh.CryptoPublicKey); ok {
		switch k := c.CryptoPublicKey().(type) {
		case *rsa.PublicKey:
			return k.N.BitLen()
		case *ecdsa.PublicKey:
			return k.Curve.Params().BitSize
		case ed25519.PublicKey:
			return 256
		}
	}
	return 0
}

// parseFailed explains a key whose structure cannot be read: damaged, or a key
// type that cannot be used for SSH.
func parseFailed(info KeyInfo, err error) error {
	var missing *ssh.PassphraseMissingError
	switch {
	case errors.As(err, &missing):
		return ErrKeyPassphraseRequired
	case errors.Is(err, x509.IncorrectPasswordError):
		return ErrKeyPassphraseWrong
	}
	return fmt.Errorf("%w：私钥内容无法解析（%s）: %v", ErrKeyUnusable, info.FormatLabel(), err)
}

// decryptFailed explains a decryption that did not produce a key. The key said
// it is encrypted and the passphrase was given: a wrong passphrase is the
// usual reason; anything else is an encryption this program cannot do, or a
// damaged file.
func decryptFailed(err error) error {
	if errors.Is(err, x509.IncorrectPasswordError) {
		return ErrKeyPassphraseWrong
	}
	return fmt.Errorf("%w：私钥无法解密（%v）；可用 ssh-keygen -p -f <私钥文件> 另存为未加密，或 OpenSSH 默认的加密方式", ErrKeyUnusable, err)
}

// openSSHComment returns the comment an unencrypted OpenSSH-format private key
// carries: usually who made it and where. The comment sits inside the private
// section, so an encrypted one keeps it until it is unlocked; an empty result
// is normal (cloud .pem files have none).
func openSSHComment(body []byte) string {
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(body, []byte(magic)) {
		return ""
	}
	var file struct {
		CipherName   string
		KdfName      string
		KdfOpts      string
		NumKeys      uint32
		PubKey       []byte
		PrivKeyBlock []byte
	}
	if ssh.Unmarshal(body[len(magic):], &file) != nil || file.CipherName != "none" || file.KdfName != "none" {
		return ""
	}
	var section struct {
		Check1  uint32
		Check2  uint32
		Keytype string
		Rest    []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(file.PrivKeyBlock, &section) != nil {
		return ""
	}
	var comment string
	switch section.Keytype {
	case ssh.KeyAlgoRSA:
		var k struct {
			N, E, D, Iqmp, P, Q *big.Int
			Comment             string
			Pad                 []byte `ssh:"rest"`
		}
		if ssh.Unmarshal(section.Rest, &k) == nil {
			comment = k.Comment
		}
	case ssh.KeyAlgoED25519:
		var k struct {
			Pub     []byte
			Priv    []byte
			Comment string
			Pad     []byte `ssh:"rest"`
		}
		if ssh.Unmarshal(section.Rest, &k) == nil {
			comment = k.Comment
		}
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		var k struct {
			Curve   string
			Pub     []byte
			D       *big.Int
			Comment string
			Pad     []byte `ssh:"rest"`
		}
		if ssh.Unmarshal(section.Rest, &k) == nil {
			comment = k.Comment
		}
	}
	return strings.TrimSpace(comment)
}

// normalizeKeyText makes a key pasted from elsewhere parse like the file it
// came from: a UTF-8 BOM, Windows line ends, or newlines escaped to "\n" as
// in a JSON string or an environment variable.
func normalizeKeyText(key string) string {
	key = strings.TrimPrefix(key, "\ufeff")
	key = strings.ReplaceAll(key, "\r\n", "\n")
	key = strings.ReplaceAll(key, "\r", "\n")
	key = strings.TrimSpace(key)
	if !strings.Contains(key, "\n") && strings.Contains(key, `\n`) && strings.Contains(key, "-----BEGIN") {
		key = strings.ReplaceAll(key, `\n`, "\n")
	}
	return key
}

func hasPEMHeader(text, typ string) bool {
	return strings.Contains(text, "-----BEGIN "+typ+"-----")
}

// notAKeyError says what a file that holds no readable private key is, where
// that can be told: the mistakes people make with .pem files are few.
func notAKeyError(text string) error {
	switch {
	case strings.Contains(text, "PuTTY-User-Key-File-"):
		return fmt.Errorf("%w：这是 PuTTY 私钥（.ppk 格式），请先用 puttygen 转成 OpenSSH 或 PEM 格式（Conversions → Export OpenSSH key）", ErrKeyUnusable)
	case strings.Contains(text, "BEGIN SSH2 ENCRYPTED PRIVATE KEY"):
		return fmt.Errorf("%w：这是旧版 ssh.com 格式的私钥，不受支持；请另备一把 OpenSSH 或 PEM 格式的私钥", ErrKeyUnusable)
	case hasPEMHeader(text, "CERTIFICATE"), hasPEMHeader(text, "TRUSTED CERTIFICATE"), hasPEMHeader(text, "X509 CERTIFICATE"):
		return fmt.Errorf("%w：这是证书（CERTIFICATE），不是私钥", ErrKeyUnusable)
	case hasPEMHeader(text, "PUBLIC KEY"), hasPEMHeader(text, "RSA PUBLIC KEY"), hasPEMHeader(text, "EC PUBLIC KEY"), hasPEMHeader(text, "SSH2 PUBLIC KEY"):
		return fmt.Errorf("%w：这是公钥（PUBLIC KEY），不是私钥；请选择 .pem、id_rsa 这样的私钥文件", ErrKeyUnusable)
	case looksLikeAuthorizedKey(text):
		return fmt.Errorf("%w：这是公钥文件（ssh-ed25519 AAAA... 这样的行，通常是 .pub），不是私钥；请选择对应的私钥文件", ErrKeyUnusable)
	case strings.Contains(text, "PRIVATE KEY"):
		return fmt.Errorf("%w：私钥内容不完整或已损坏；请确认从 -----BEGIN 到 -----END 整段完整，文件没有被截断", ErrKeyUnusable)
	case !isPrintableText(text):
		return fmt.Errorf("%w：这是二进制内容，不是 PEM 文本（DER / PKCS#12 请先导出为 PEM 私钥）", ErrKeyUnusable)
	}
	return fmt.Errorf("%w：没有找到私钥；私钥文件是文本，以 -----BEGIN ... PRIVATE KEY----- 开头", ErrKeyUnusable)
}

// looksLikeAuthorizedKey reports a line of an authorized_keys or .pub file:
// a key type followed by base64.
func looksLikeAuthorizedKey(text string) bool {
	line := strings.TrimSpace(text)
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return false
	}
	switch fields[0] {
	case ssh.KeyAlgoRSA, ssh.KeyAlgoDSA, ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256,
		ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return true
	}
	return false
}

func isPrintableText(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 && c != '\t' && c != '\n' || c == 0x7f {
			return false
		}
	}
	return true
}

// errPassphrase marks a decryption that did not hold up, as opposed to one
// this program cannot attempt.
var errPassphrase = errors.New("incorrect passphrase")

// decryptPKCS8 unlocks an EncryptedPrivateKeyInfo (RFC 5958). Only PBES2
// (RFC 8018) is implemented, which is every encrypted PKCS#8 file openssl
// writes today: PBKDF2 with HMAC-SHA-1 or -2, and AES or 3DES in CBC mode.
// It returns errPassphrase when the result is not what the padding or the
// structure of a key demands.
func decryptPKCS8(der []byte, passphrase string) ([]byte, error) {
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) > 0 {
		return nil, errors.New("加密的 PKCS#8 私钥结构无法解析")
	}
	if !info.Algorithm.Algorithm.Equal(oidPBES2) {
		return nil, fmt.Errorf("私钥用的加密方式不受支持（%v），仅支持 PBES2", info.Algorithm.Algorithm)
	}
	var params struct {
		KDF        pkix.AlgorithmIdentifier
		Encryption pkix.AlgorithmIdentifier
	}
	if rest, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &params); err != nil || len(rest) > 0 {
		return nil, errors.New("PBES2 参数无法解析")
	}
	if !params.KDF.Algorithm.Equal(oidPBKDF2) {
		return nil, fmt.Errorf("私钥用的密钥派生方式不受支持（%v），仅支持 PBKDF2", params.KDF.Algorithm)
	}
	var kdf struct {
		Salt       []byte
		Iterations int
		KeyLength  int                      `asn1:"optional"`
		PRF        pkix.AlgorithmIdentifier `asn1:"optional"` // hmacWithSHA1 when left out
	}
	if rest, err := asn1.Unmarshal(params.KDF.Parameters.FullBytes, &kdf); err != nil || len(rest) > 0 {
		return nil, errors.New("PBKDF2 参数无法解析")
	}
	prf := oidHMACWithSHA1
	if len(kdf.PRF.Algorithm) > 0 {
		prf = kdf.PRF.Algorithm
	}
	newHash := pbkdf2Hash(prf)
	if newHash == nil {
		return nil, fmt.Errorf("私钥用的 PRF 不受支持（%v），仅支持 HMAC-SHA1 / SHA-2", prf)
	}
	newCipher, keyLen, blockSize := pbes2Cipher(params.Encryption.Algorithm)
	if newCipher == nil {
		return nil, fmt.Errorf("私钥用的加密算法不受支持（%v），仅支持 AES-128/192/256-CBC 与 3DES-CBC", params.Encryption.Algorithm)
	}
	if kdf.KeyLength > 0 && kdf.KeyLength != keyLen {
		return nil, fmt.Errorf("PBKDF2 的密钥长度 %d 与加密算法不符", kdf.KeyLength)
	}
	var iv []byte
	if rest, err := asn1.Unmarshal(params.Encryption.Parameters.FullBytes, &iv); err != nil || len(rest) > 0 {
		return nil, errors.New("加密算法的 IV 无法解析")
	}
	if len(iv) != blockSize || len(kdf.Salt) == 0 || kdf.Iterations < 1 {
		return nil, errors.New("PBES2 参数不完整")
	}
	key, err := pbkdf2.Key(newHash, passphrase, kdf.Salt, kdf.Iterations, keyLen)
	if err != nil {
		return nil, err
	}
	block, err := newCipher(key)
	if err != nil {
		return nil, err
	}
	if len(info.Data) == 0 || len(info.Data)%blockSize != 0 {
		return nil, errPassphrase
	}
	out := make([]byte, len(info.Data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, info.Data)
	return pkcs7Unpad(out, blockSize)
}

var (
	oidPBES2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}

	oidHMACWithSHA1       = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACWithSHA224     = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 8}
	oidHMACWithSHA256     = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACWithSHA384     = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACWithSHA512     = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
	oidHMACWithSHA512_224 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 12}
	oidHMACWithSHA512_256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 13}

	oidAES128CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidDESede3CBC = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
)

// pbkdf2Hash returns the hash of the PRF algorithm, or nil when it is not one
// this program implements.
func pbkdf2Hash(oid asn1.ObjectIdentifier) func() hash.Hash {
	switch {
	case oid.Equal(oidHMACWithSHA1):
		return sha1.New
	case oid.Equal(oidHMACWithSHA224):
		return sha256.New224
	case oid.Equal(oidHMACWithSHA256):
		return sha256.New
	case oid.Equal(oidHMACWithSHA384):
		return sha512.New384
	case oid.Equal(oidHMACWithSHA512):
		return sha512.New
	case oid.Equal(oidHMACWithSHA512_224):
		return sha512.New512_224
	case oid.Equal(oidHMACWithSHA512_256):
		return sha512.New512_256
	}
	return nil
}

// pbes2Cipher returns the block cipher of the encryption scheme with the key
// length it takes and its block size, or a nil constructor for any other.
func pbes2Cipher(oid asn1.ObjectIdentifier) (newCipher func([]byte) (cipher.Block, error), keyLen, blockSize int) {
	switch {
	case oid.Equal(oidAES128CBC):
		return aes.NewCipher, 16, aes.BlockSize
	case oid.Equal(oidAES192CBC):
		return aes.NewCipher, 24, aes.BlockSize
	case oid.Equal(oidAES256CBC):
		return aes.NewCipher, 32, aes.BlockSize
	case oid.Equal(oidDESede3CBC):
		return des.NewTripleDESCipher, 24, des.BlockSize
	}
	return nil, 0, 0
}

// pkcs7Unpad removes the padding CBC encryption adds to whole blocks.
func pkcs7Unpad(b []byte, blockSize int) ([]byte, error) {
	if len(b) == 0 {
		return nil, errPassphrase
	}
	n := int(b[len(b)-1])
	if n == 0 || n > blockSize || n > len(b) {
		return nil, errPassphrase
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, errPassphrase
		}
	}
	return b[:len(b)-n], nil
}
