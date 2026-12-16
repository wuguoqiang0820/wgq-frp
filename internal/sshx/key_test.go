package sshx

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// The passphrase of every encrypted file in testdata.
const fixturePassphrase = "test-passphrase"

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// fixtureKey is the public key a `.pub` fixture holds.
func fixtureKey(t *testing.T, name string) ssh.PublicKey {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fixture(t, name)))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return pub
}

func fingerprint(t *testing.T, name string) string {
	t.Helper()
	return ssh.FingerprintSHA256(fixtureKey(t, name))
}

// Every private key format the tools in the field write: the same public key
// in each of its encodings opens, and is named, the same way.
func TestEveryPrivateKeyFileFormatOpens(t *testing.T) {
	const pass = fixturePassphrase
	cases := []struct {
		file, passphrase, format, algorithm string
		bits                                int
		encrypted                           bool
	}{
		{"rsa-pkcs1.pem", "", "pkcs1", "ssh-rsa", 2048, false},
		{"rsa-pkcs1-aes256.pem", pass, "pkcs1", "ssh-rsa", 2048, true},
		{"ec-sec1.pem", "", "sec1", "ecdsa-sha2-nistp256", 256, false},
		{"ec-sec1-aes128.pem", pass, "sec1", "ecdsa-sha2-nistp256", 256, true},
		{"rsa-openssh.pem", "", "openssh", "ssh-rsa", 3072, false},
		{"ed25519-openssh.pem", "", "openssh", "ssh-ed25519", 256, false},
		{"ed25519-enc.pem", pass, "openssh", "ssh-ed25519", 256, true},
		{"rsa-pkcs8.pem", "", "pkcs8", "ssh-rsa", 2048, false},
		{"ec-pkcs8.pem", "", "pkcs8", "ecdsa-sha2-nistp256", 256, false},
		{"ed25519-pkcs8.pem", "", "pkcs8", "ssh-ed25519", 256, false},
		{"ec-pkcs8-enc.pem", pass, "pkcs8", "ecdsa-sha2-nistp256", 256, true},
		{"rsa-pkcs8-enc-aes128-sha1.pem", pass, "pkcs8", "ssh-rsa", 2048, true},
		{"rsa-pkcs8-enc-aes192-sha512.pem", pass, "pkcs8", "ssh-rsa", 2048, true},
		{"rsa-pkcs8-enc-aes256-sha224.pem", pass, "pkcs8", "ssh-rsa", 2048, true},
		{"rsa-pkcs8-enc-aes256-sha256.pem", pass, "pkcs8", "ssh-rsa", 2048, true},
		{"rsa-pkcs8-enc-aes256-sha384.pem", pass, "pkcs8", "ssh-rsa", 2048, true},
		{"rsa-pkcs8-enc-aes256-sha512-224.pem", pass, "pkcs8", "ssh-rsa", 2048, true},
		{"rsa-pkcs8-enc-aes256-sha512-256.pem", pass, "pkcs8", "ssh-rsa", 2048, true},
		{"rsa-pkcs8-enc-des3-sha1.pem", pass, "pkcs8", "ssh-rsa", 2048, true},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			key := fixture(t, tc.file)
			want := fingerprint(t, tc.file+".pub")
			wantLine := strings.Join(strings.Fields(fixture(t, tc.file+".pub"))[:2], " ")

			signer, err := ParseKey(key, tc.passphrase)
			if err != nil {
				t.Fatalf("with its passphrase: %v", err)
			}
			if got := ssh.FingerprintSHA256(signer.PublicKey()); got != want {
				t.Errorf("the key that came out is another one: %s, want %s", got, want)
			}
			info, err := InspectKey(key, tc.passphrase)
			if err != nil {
				t.Fatalf("inspect with its passphrase: %v", err)
			}
			if info.Format != tc.format || info.Encrypted != tc.encrypted || info.Algorithm != tc.algorithm ||
				info.Bits != tc.bits || info.Fingerprint != want || info.PublicKey != wantLine {
				t.Errorf("info = %+v\nwant format %s, encrypted %v, %s %d, %s, %s",
					info, tc.format, tc.encrypted, tc.algorithm, tc.bits, want, wantLine)
			}

			if !tc.encrypted {
				// A passphrase given for a key that needs none is not an error.
				if _, err := ParseKey(key, "some stray passphrase"); err != nil {
					t.Errorf("a passphrase for an unencrypted key: %v", err)
				}
				return
			}
			if _, err := ParseKey(key, ""); !errors.Is(err, ErrKeyPassphraseRequired) {
				t.Errorf("without the passphrase: %v, want %v", err, ErrKeyPassphraseRequired)
			}
			if _, err := ParseKey(key, "not-it"); !errors.Is(err, ErrKeyPassphraseWrong) {
				t.Errorf("with a wrong passphrase: %v, want %v", err, ErrKeyPassphraseWrong)
			}
		})
	}
}

func TestAKeyIsNamedByTypeFormatAndComment(t *testing.T) {
	cases := []struct {
		file, label, format, comment string
	}{
		{"rsa-openssh.pem", "RSA 3072", "OpenSSH", "frpdeck-test"},
		{"ed25519-openssh.pem", "Ed25519", "OpenSSH", "frpdeck-test"},
		{"ec-sec1.pem", "ECDSA P-256", "PEM (SEC1)", ""},
		{"rsa-pkcs1.pem", "RSA 2048", "PEM (PKCS#1)", ""},
		{"rsa-pkcs8.pem", "RSA 2048", "PEM (PKCS#8)", ""},
	}
	for _, tc := range cases {
		info, err := InspectKey(fixture(t, tc.file), "")
		if err != nil {
			t.Errorf("%s: %v", tc.file, err)
			continue
		}
		if info.Label() != tc.label || info.FormatLabel() != tc.format || info.Comment != tc.comment {
			t.Errorf("%s: %q, %q, comment %q; want %q, %q, %q",
				tc.file, info.Label(), info.FormatLabel(), info.Comment, tc.label, tc.format, tc.comment)
		}
	}
	info, err := InspectKey(fixture(t, "rsa-pkcs8-enc-des3-sha1.pem"), fixturePassphrase)
	if err != nil || info.FormatLabel() != "PKCS#8" || info.Label() != "RSA 2048" {
		t.Errorf("encrypted PKCS#8: %+v, %v", info, err)
	}
	if (KeyInfo{}).Label() != "未知" || (KeyInfo{Format: "pkcs8", Encrypted: true}).Label() != "私钥" {
		t.Error("a key whose type is not known yet is still called something")
	}
}

// An encrypted key tells what it can before anyone asks for its passphrase:
// the OpenSSH format keeps the public key outside the encrypted part.
func TestAnEncryptedKeyIsNamedBeforeItIsUnlocked(t *testing.T) {
	info, err := InspectKey(fixture(t, "ed25519-enc.pem"), "")
	if !errors.Is(err, ErrKeyPassphraseRequired) {
		t.Fatalf("err = %v, want %v", err, ErrKeyPassphraseRequired)
	}
	want := fingerprint(t, "ed25519-enc.pem.pub")
	if info.Encrypted != true || info.Format != "openssh" || info.Label() != "Ed25519" || info.Fingerprint != want {
		t.Errorf("before unlocking: %+v, want openssh, encrypted, Ed25519, %s", info, want)
	}

	// PEM encryption hides the whole key: all it says is that it is encrypted.
	info, err = InspectKey(fixture(t, "rsa-pkcs8-enc-aes256-sha256.pem"), "")
	if !errors.Is(err, ErrKeyPassphraseRequired) {
		t.Fatalf("err = %v, want %v", err, ErrKeyPassphraseRequired)
	}
	if info != (KeyInfo{Format: "pkcs8", Encrypted: true}) {
		t.Errorf("before unlocking: %+v", info)
	}
}

func TestWhatIsNotAPrivateKeySaysSo(t *testing.T) {
	cases := []struct{ file, content, want string }{
		{"certificate.pem", "", "证书"},
		{"public-key.pem", "", "公钥（PUBLIC KEY）"},
		{"authorized_keys.pub", "", "公钥文件"},
		{"putty.ppk", "", "PuTTY"},
		{"binary.der", "", "二进制"},
		{"truncated.pem", "", "不完整"},
		{"not-a-key.txt", "", "没有找到私钥"},
		{"", "", "内容为空"},
		{"", "-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----", "DSA"},
		{"", "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nAAAA\n---- END SSH2 ENCRYPTED PRIVATE KEY ----", "ssh.com"},
		{"", "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----", "无法解析"},
		{"", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----", "无法解析"},
	}
	for _, tc := range cases {
		t.Run(tc.file+"|"+tc.want, func(t *testing.T) {
			content := tc.content
			if tc.file != "" {
				content = fixture(t, tc.file)
			}
			signer, err := ParseKey(content, fixturePassphrase)
			if signer != nil || !errors.Is(err, ErrKeyUnusable) {
				t.Fatalf("err = %v, want a %v error", err, ErrKeyUnusable)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not say %q", err, tc.want)
			}
			if !IsKeyError(err) {
				t.Errorf("IsKeyError does not know %v", err)
			}
			// What went wrong with a key is said without quoting the key.
			if body := strings.Split(content, "AAAA")[0]; len(body) > 60 && strings.Contains(err.Error(), body) {
				t.Errorf("error quotes the file: %q", err)
			}
		})
	}
	if IsKeyError(errors.New("something else")) {
		t.Error("IsKeyError claims an error that is not about a key")
	}
}

// A key pasted into a text box does not always arrive as the file reads.
func TestAKeyPastedFromElsewhereIsReadTheSame(t *testing.T) {
	key := fixture(t, "rsa-pkcs1.pem")
	want := fingerprint(t, "rsa-pkcs1.pem.pub")
	bom := string([]byte{0xEF, 0xBB, 0xBF}) // a UTF-8 byte order mark
	for name, text := range map[string]string{
		"windows line ends":           strings.ReplaceAll(key, "\n", "\r\n"),
		"a byte order mark":           bom + key,
		"words above the key":         "here you go:\n" + key + "\nregards",
		"newlines escaped as in JSON": strings.ReplaceAll(strings.TrimSpace(key), "\n", `\n`),
		"a certificate above it":      fixture(t, "certificate.pem") + "\n" + key,
		"extra blank lines":           "\n\n" + key + "\n\n",
	} {
		signer, err := ParseKey(text, "")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := ssh.FingerprintSHA256(signer.PublicKey()); got != want {
			t.Errorf("%s: another key came out: %s", name, got)
		}
	}
}

func TestReadKeyFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.WriteFile(filepath.Join(home, "web.pem"), []byte(fixture(t, "ed25519-openssh.pem")), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadKeyFile("~/web.pem")
	if err != nil {
		t.Fatalf("~/ path: %v", err)
	}
	if got != fixture(t, "ed25519-openssh.pem") {
		t.Error("the file did not come back as it is")
	}

	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"a missing file": filepath.Join(home, "nope.pem"),
		"a directory":    home,
		"an empty file":  empty,
	} {
		if _, err := ReadKeyFile(path); err == nil {
			t.Errorf("%s: no error", name)
		} else if !strings.Contains(err.Error(), path) {
			t.Errorf("%s: error %q does not name the path", name, err)
		}
	}
}

// Every cipher with every PRF of PBES2, both ways round in-process, so that
// each branch is run and not only what openssl was asked to write to testdata.
func TestEveryPBES2CipherAndPRF(t *testing.T) {
	const pass = "a passphrase with spaces, punctuation! and 2 digits"
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	want := ssh.FingerprintSHA256(publicKeyOf(t, &rsaKey.PublicKey))

	for _, cipherOID := range []asn1.ObjectIdentifier{oidAES128CBC, oidAES192CBC, oidAES256CBC, oidDESede3CBC} {
		for _, prf := range []asn1.ObjectIdentifier{
			{}, oidHMACWithSHA1, oidHMACWithSHA224, oidHMACWithSHA256,
			oidHMACWithSHA384, oidHMACWithSHA512, oidHMACWithSHA512_224, oidHMACWithSHA512_256,
		} {
			name := cipherOID.String() + " with " + prf.String() // none: the default of the format
			key := string(encryptPKCS8(t, der, pass, pbes2IDs{cipher: cipherOID, prf: prf}))
			signer, err := ParseKey(key, pass)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if got := ssh.FingerprintSHA256(signer.PublicKey()); got != want {
				t.Errorf("%s: another key came out", name)
			}
			if _, err := ParseKey(key, pass+"x"); !errors.Is(err, ErrKeyPassphraseWrong) {
				t.Errorf("%s, wrong passphrase: %v", name, err)
			}
			if _, err := ParseKey(key, ""); !errors.Is(err, ErrKeyPassphraseRequired) {
				t.Errorf("%s, no passphrase: %v", name, err)
			}
		}
	}
}

func TestAnEncryptionThisProgramCannotDoIsSaidSo(t *testing.T) {
	der, err := x509.MarshalPKCS8PrivateKey(testEd25519(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		ids  pbes2IDs
		want string
	}{
		"another encryption scheme": {pbes2IDs{scheme: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}, cipher: oidAES256CBC}, "加密方式"},
		"another key derivation":    {pbes2IDs{kdf: asn1.ObjectIdentifier{1, 2, 3}, cipher: oidAES256CBC}, "密钥派生方式"},
		"another PRF":               {pbes2IDs{prf: asn1.ObjectIdentifier{1, 2, 3}, cipher: oidAES256CBC}, "PRF"},
		"another cipher":            {pbes2IDs{cipher: asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 2}}, "加密算法"},
	} {
		key := string(encryptPKCS8(t, der, fixturePassphrase, tc.ids))
		_, err := ParseKey(key, fixturePassphrase)
		if !errors.Is(err, ErrKeyUnusable) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want a %v error that says %q", name, err, ErrKeyUnusable, tc.want)
		}
	}
	// Not even PEM: bytes that are no encrypted key at all.
	if _, err := decryptPKCS8([]byte{0x30, 0x03, 0x02, 0x01}, fixturePassphrase); err == nil || errors.Is(err, errPassphrase) {
		t.Errorf("garbage DER: %v", err)
	}
}

// pbes2IDs are the object identifiers an encrypted PKCS#8 file names. One
// left out is the default of the format.
type pbes2IDs struct {
	scheme, kdf, cipher, prf asn1.ObjectIdentifier
}

// encryptPKCS8 is what decryptPKCS8 undoes: keyDER under passphrase with the
// given cipher and PRF. An identifier a test passes to see refused is only
// named in the file; the bytes are encrypted so that the refusal is what is
// read, and not a damaged file.
func encryptPKCS8(t *testing.T, keyDER []byte, passphrase string, ids pbes2IDs) []byte {
	t.Helper()
	if len(ids.scheme) == 0 {
		ids.scheme = oidPBES2
	}
	if len(ids.kdf) == 0 {
		ids.kdf = oidPBKDF2
	}
	newCipher, keyLen, blockSize := pbes2Cipher(ids.cipher)
	if newCipher == nil {
		newCipher, keyLen, blockSize = aes.NewCipher, 32, aes.BlockSize
	}
	newHash := pbkdf2Hash(ids.prf)
	if newHash == nil {
		newHash = sha1.New
	}

	salt := bytes.Repeat([]byte{0x5a}, 16)
	iv := bytes.Repeat([]byte{0xa5}, blockSize)
	key, err := pbkdf2.Key(newHash, passphrase, salt, 1000, keyLen)
	if err != nil {
		t.Fatal(err)
	}
	block, err := newCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	padLen := blockSize - len(keyDER)%blockSize
	plain := append(bytes.Clone(keyDER), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, plain)

	// A pointer, not a zero RawValue, is what leaves a parameter out: a zero
	// RawValue would be written as an empty element of its own.
	// The DER is laid out by hand: encoding/asn1 cannot leave a field out, and
	// an encryption the format names is not always one this test can do.
	algID := func(oid asn1.ObjectIdentifier, params ...[]byte) []byte {
		return der(0x30, append([][]byte{derOID(oid)}, params...)...)
	}
	kdfBody := [][]byte{der(0x04, salt), der(0x02, []byte{0x03, 0xe8})} // salt, 1000 iterations
	if len(ids.prf) > 0 {
		kdfBody = append(kdfBody, algID(ids.prf)) // left out: the default of the format
	}
	scheme := der(0x30,
		algID(ids.kdf, der(0x30, kdfBody...)),
		algID(ids.cipher, der(0x04, iv)))
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY",
		Bytes: der(0x30, algID(ids.scheme, scheme), der(0x04, out))})
}

// der is one DER element: its tag, the length of its contents, its contents.
func der(tag byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	out := []byte{tag}
	switch n := len(body); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

func derOID(oid asn1.ObjectIdentifier) []byte {
	b, err := asn1.Marshal(oid)
	if err != nil {
		panic(err)
	}
	return b
}

func testEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// pemOf lays DER bytes out as a PEM block, the way key files are written.
func pemOf(typ string, der []byte, err error) string {
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

// pkcs1DER, sec1DER and pkcs8DER are a key as the DER bytes of its format.
func pkcs1DER(key *rsa.PrivateKey) []byte { return x509.MarshalPKCS1PrivateKey(key) }

func sec1DER(key *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		panic(err)
	}
	return der
}

func pkcs8DER(key any) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return der
}

// opensshPEM is a key as ssh-keygen writes it.
func opensshPEM(block *pem.Block, err error) string {
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(block))
}

// publicKeyOf is key as an SSH public key.
func publicKeyOf(t *testing.T, key crypto.PublicKey) ssh.PublicKey {
	t.Helper()
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// publicHalf is the public half of a key made in the test.
func publicHalf(raw any) crypto.PublicKey {
	switch k := raw.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	case ed25519.PrivateKey:
		return k.Public()
	}
	panic(fmt.Sprintf("unknown key %T", raw))
}

// encryptPKCS8DER is the PBES2-encrypted PKCS#8 of keyDER, as DER bytes.
func encryptPKCS8DER(t *testing.T, der []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(encryptPKCS8(t, der, fixturePassphrase, pbes2IDs{cipher: oidAES256CBC, prf: oidHMACWithSHA256}))
	return block.Bytes
}

// Keys made in the test, in the encodings Go itself writes.
func TestKeysMadeHereOpenToo(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	edKey := testEd25519(t)
	for name, tc := range map[string]struct {
		raw       any
		text      string
		comment   string
		encrypted bool
	}{
		"OpenSSH RSA":       {rsaKey, opensshPEM(ssh.MarshalPrivateKey(rsaKey, "rsa@made-here")), "rsa@made-here", false},
		"OpenSSH EC":        {ecKey, opensshPEM(ssh.MarshalPrivateKey(ecKey, "ec@made-here")), "ec@made-here", false},
		"OpenSSH Ed25519":   {edKey, opensshPEM(ssh.MarshalPrivateKey(edKey, "ed@made-here")), "ed@made-here", false},
		"OpenSSH encrypted": {ecKey, opensshPEM(ssh.MarshalPrivateKeyWithPassphrase(ecKey, "ec@made-here", []byte(fixturePassphrase))), "", true},
		"PKCS#1":            {rsaKey, pemOf("RSA PRIVATE KEY", pkcs1DER(rsaKey), nil), "", false},
		"SEC1":              {ecKey, pemOf("EC PRIVATE KEY", sec1DER(ecKey), nil), "", false},
		"PKCS#8":            {edKey, pemOf("PRIVATE KEY", pkcs8DER(edKey), nil), "", false},
		"PKCS#8 encrypted":  {ecKey, pemOf("ENCRYPTED PRIVATE KEY", encryptPKCS8DER(t, pkcs8DER(ecKey)), nil), "", true},
	} {
		signer, err := ParseKey(tc.text, fixturePassphrase)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		want := ssh.FingerprintSHA256(publicKeyOf(t, publicHalf(tc.raw)))
		if got := ssh.FingerprintSHA256(signer.PublicKey()); got != want {
			t.Errorf("%s: another key came out: %s, want %s", name, got, want)
		}
		info, _ := InspectKey(tc.text, fixturePassphrase)
		if info.Encrypted != tc.encrypted || info.Comment != tc.comment {
			t.Errorf("%s: encrypted %v, comment %q; want %v, %q", name, info.Encrypted, info.Comment, tc.encrypted, tc.comment)
		}
	}
}

// sshTestServer is an sshd for the tests. It lets in the public keys and the
// password it was given, and does nothing else: what happens after login is
// not what these tests are about.
type sshTestServer struct {
	addr       string
	handshakes atomic.Int32 // connections that reached the server
}

// startSSHServer: allowed nil turns public key login off, password "" turns
// password login off.
func startSSHServer(t *testing.T, allowed []ssh.PublicKey, password string) *sshTestServer {
	t.Helper()
	host, err := ssh.NewSignerFromKey(testEd25519(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{}
	if allowed != nil {
		cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			for _, a := range allowed {
				if bytes.Equal(key.Marshal(), a.Marshal()) {
					return nil, nil
				}
			}
			return nil, errors.New("not a key this server knows")
		}
	}
	if password != "" {
		cfg.PasswordCallback = func(_ ssh.ConnMetadata, given []byte) (*ssh.Permissions, error) {
			if string(given) == password {
				return nil, nil
			}
			return nil, errors.New("wrong password")
		}
	}
	cfg.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &sshTestServer{addr: ln.Addr().String()}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				s.handshakes.Add(1)
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go func() {
					for ch := range chans {
						_ = ch.Reject(ssh.Prohibited, "nothing to do here")
					}
				}()
				for range reqs {
				}
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

// dial opens a connection to the test server and closes it again; what is
// left is whether it got in.
func (s *sshTestServer) dial(tr Target) error {
	host, port, _ := net.SplitHostPort(s.addr)
	tr.Host, tr.Port = host, 22
	if p, err := strconv.Atoi(port); err == nil {
		tr.Port = p
	}
	tr.Insecure, tr.Timeout = true, 3*time.Second
	c, err := Dial(context.Background(), tr)
	if err != nil {
		return err
	}
	return c.Close()
}

func TestDialWithAPrivateKey(t *testing.T) {
	classic := fixture(t, "rsa-pkcs1.pem")
	encrypted := fixture(t, "rsa-pkcs1-aes256.pem")
	encryptedEd := fixture(t, "ed25519-enc.pem")
	classicPub := fixtureKey(t, "rsa-pkcs1.pem.pub")
	otherPub := fixtureKey(t, "ed25519-openssh.pem.pub")
	encryptedPub := fixtureKey(t, "rsa-pkcs1-aes256.pem.pub")
	encryptedEdPub := fixtureKey(t, "ed25519-enc.pem.pub")
	withKey := Target{User: "root", PrivateKey: classic}

	srv := startSSHServer(t, []ssh.PublicKey{classicPub, encryptedPub, encryptedEdPub}, "")

	t.Run("a classic .pem gets in", func(t *testing.T) {
		if err := srv.dial(withKey); err != nil {
			t.Fatalf("the key the server knows: %v", err)
		}
	})

	t.Run("an encrypted .pem gets in with its passphrase", func(t *testing.T) {
		if err := srv.dial(Target{User: "root", PrivateKey: encrypted, KeyPassphrase: fixturePassphrase}); err != nil {
			t.Errorf("PEM with DEK-Info: %v", err)
		}
		if err := srv.dial(Target{User: "root", PrivateKey: encryptedEd, KeyPassphrase: fixturePassphrase}); err != nil {
			t.Errorf("OpenSSH with a passphrase: %v", err)
		}
	})

	t.Run("a key the server does not know", func(t *testing.T) {
		err := srv.dial(Target{User: "root", PrivateKey: fixture(t, "ed25519-openssh.pem")})
		for _, w := range []string{"SSH 认证失败", "拒绝了这把私钥", fingerprint(t, "ed25519-openssh.pem.pub"), "authorized_keys"} {
			if err == nil || !strings.Contains(err.Error(), w) {
				t.Errorf("error %v does not say %q", err, w)
			}
		}
	})

	t.Run("a password where only keys get in", func(t *testing.T) {
		err := srv.dial(Target{User: "root", Password: "let-me-in"})
		if err == nil || !strings.Contains(err.Error(), "不接受密码登录") {
			t.Errorf("got %v", err)
		}
	})

	t.Run("a key that cannot be used never reaches the server", func(t *testing.T) {
		before := srv.handshakes.Load()
		if err := srv.dial(Target{User: "root", PrivateKey: encrypted}); !errors.Is(err, ErrKeyPassphraseRequired) {
			t.Errorf("no passphrase: %v", err)
		}
		if err := srv.dial(Target{User: "root", PrivateKey: encrypted, KeyPassphrase: "nope"}); !errors.Is(err, ErrKeyPassphraseWrong) {
			t.Errorf("wrong passphrase: %v", err)
		}
		if err := srv.dial(Target{User: "root", PrivateKey: "not a key"}); !errors.Is(err, ErrKeyUnusable) {
			t.Errorf("not a key: %v", err)
		}
		if got := srv.handshakes.Load() - before; got != 0 {
			t.Errorf("%d connections were made for keys that cannot be used", got)
		}
		// A key that needs no passphrase is unaffected by being given one.
		if err := srv.dial(Target{User: "root", PrivateKey: classic, KeyPassphrase: "stray"}); err != nil {
			t.Errorf("a stray passphrase for an unencrypted key: %v", err)
		}
	})

	t.Run("the key is fine, the server does not offer that login", func(t *testing.T) {
		passwordOnly := startSSHServer(t, nil, "s3cret")
		err := passwordOnly.dial(withKey)
		if err == nil || !strings.Contains(err.Error(), "不接受私钥登录") {
			t.Errorf("key against a password-only server: %v", err)
		}
		if err := passwordOnly.dial(Target{User: "root", Password: "s3cret"}); err != nil {
			t.Errorf("the password it wants: %v", err)
		}
	})

	t.Run("a refused key falls through to the password", func(t *testing.T) {
		both := startSSHServer(t, []ssh.PublicKey{otherPub}, "s3cret")
		if err := both.dial(Target{User: "root", PrivateKey: classic, Password: "s3cret"}); err != nil {
			t.Errorf("password after a refused key: %v", err)
		}
		err := both.dial(Target{User: "root", PrivateKey: classic, Password: "wrong"})
		for _, w := range []string{"和密码都被目标机拒绝", fingerprint(t, "rsa-pkcs1.pem.pub")} {
			if err == nil || !strings.Contains(err.Error(), w) {
				t.Errorf("error %v does not say %q", err, w)
			}
		}
	})
}

func TestADialErrorNamesTheAddress(t *testing.T) {
	// Nothing listens on this port any more: refused, and said so.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := &sshTestServer{addr: ln.Addr().String()}
	_ = ln.Close()
	err = closed.dial(Target{User: "root", Password: "x"})
	if err == nil || !strings.Contains(err.Error(), closed.addr) || !strings.Contains(err.Error(), "被拒绝") {
		t.Errorf("got %v, want the address %s and the refusal in it", err, closed.addr)
	}
}

// The reason for a refused login is told from what this side offered and
// which of it the server let be tried.
func TestWhatAnAuthenticationFailureSaysOfEachMethod(t *testing.T) {
	const failed = "ssh: unable to authenticate, attempted methods %s, no supported methods remain"
	const none, key, password, both = "[none]", "[none publickey]", "[none password]", "[none publickey password]"
	cases := []struct {
		tried string
		tr    Target
		want  string
	}{
		{key, Target{}, "ssh-agent"},
		{none, Target{}, "不接受私钥登录"},
		{password, Target{Password: "x"}, "密码被目标机拒绝"},
		{none, Target{Password: "x"}, "不接受密码登录"},
		{key, Target{PrivateKey: "not a key"}, "拒绝了这把私钥"},
		{none, Target{PrivateKey: "not a key"}, "不接受私钥登录"},
		{both, Target{PrivateKey: "not a key", Password: "x"}, "和密码都被目标机拒绝"},
		{key, Target{PrivateKey: "not a key", Password: "x"}, "并且服务器不接受密码登录"},
		{password, Target{PrivateKey: "not a key", Password: "x"}, "并且服务器不接受私钥登录"},
		{none, Target{PrivateKey: "not a key", Password: "x"}, "不接受私钥或密码登录"},
	}
	for _, tc := range cases {
		got := authFailureReason(fmt.Sprintf(failed, tc.tried), tc.tr)
		if !strings.Contains(got, tc.want) {
			t.Errorf("tried %s with %v: %q does not say %q", tc.tried, tc.tr, got, tc.want)
		}
	}
}

func TestTooManyTriesIsNotReadAsAWrongKey(t *testing.T) {
	err := friendlyDialError(errors.New("ssh: disconnect, reason 2: Too many authentication failures"), Target{Host: "10.0.0.9", Port: 2222})
	if !strings.Contains(err.Error(), "认证次数超限") || !strings.Contains(err.Error(), "10.0.0.9:2222") {
		t.Errorf("got %v", err)
	}
}

// What a form or an agent is shown about a key is the same "RSA 2048" and
// "PEM (PKCS#1)" the command line prints, from the one KeyInfo.
func TestKeyInfoCarriesItsNamesForPeople(t *testing.T) {
	info, err := InspectKey(fixture(t, "rsa-pkcs1.pem"), "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"label":"RSA 2048"`, `"formatLabel":"PEM (PKCS#1)"`, `"fingerprint":"` + info.Fingerprint + `"`, `"encrypted":false`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in %s", want, b)
		}
	}
	var back KeyInfo
	if err := json.Unmarshal(b, &back); err != nil || back.Fingerprint != info.Fingerprint || back.Format != info.Format {
		t.Errorf("reading it back: %v %+v", err, back)
	}
}

// testAgent is an ssh-agent running in this process. open counts the
// connections to it, to tell whether a caller closes what it opened.
type testAgent struct {
	open atomic.Int32
}

// startAgent runs an agent holding the keys given and points SSH_AUTH_SOCK at it.
func startAgent(t *testing.T, keys ...crypto.PrivateKey) *testAgent {
	t.Helper()
	kr := agent.NewKeyring()
	for _, k := range keys {
		if err := kr.Add(agent.AddedKey{PrivateKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	a := &testAgent{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			a.open.Add(1)
			go func() {
				defer conn.Close()
				defer a.open.Add(-1)
				_ = agent.ServeAgent(kr, conn)
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	t.Setenv("SSH_AUTH_SOCK", ln.Addr().String())
	return a
}

// eventually waits, for a while, for what to be true.
func eventually(t *testing.T, what string, trueYet func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); !trueYet(); {
		if time.Now().After(deadline) {
			t.Errorf("gave up waiting for %s", what)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// With no key and no password named, the local ssh-agent is what logs in. Its
// keys sign through the connection to the agent, so that connection has to be
// open while the handshake runs, and closed once it is over.
func TestTheLocalAgentLogsInWhenNoKeyIsGiven(t *testing.T) {
	known, other := testEd25519(t), testEd25519(t)
	srv := startSSHServer(t, []ssh.PublicKey{publicKeyOf(t, known.Public()), fixtureKey(t, "rsa-pkcs1.pem.pub")}, "s3cret")
	const agentClosed = "the connection to the agent to be closed after the handshake"

	t.Run("a key in the agent gets in", func(t *testing.T) {
		a := startAgent(t, known)
		if err := srv.dial(Target{User: "root"}); err != nil {
			t.Fatalf("the agent holds the key the server knows: %v", err)
		}
		eventually(t, agentClosed, func() bool { return a.open.Load() == 0 })
	})

	t.Run("a refused agent key falls through to the password", func(t *testing.T) {
		a := startAgent(t, other)
		if err := srv.dial(Target{User: "root", Password: "s3cret"}); err != nil {
			t.Errorf("password after the agent's key was refused: %v", err)
		}
		eventually(t, agentClosed, func() bool { return a.open.Load() == 0 })
	})

	t.Run("nothing the server knows: said so, and the agent is let go", func(t *testing.T) {
		a := startAgent(t, other)
		err := srv.dial(Target{User: "root"})
		if err == nil || !strings.Contains(err.Error(), "ssh-agent") || !strings.Contains(err.Error(), "不被目标机认可") {
			t.Errorf("got %v, want it said that neither the agent nor the default keys were accepted", err)
		}
		eventually(t, agentClosed, func() bool { return a.open.Load() == 0 })
	})

	t.Run("a key named on the command line is not the agent's business", func(t *testing.T) {
		a := startAgent(t, other)
		if err := srv.dial(Target{User: "root", PrivateKey: fixture(t, "rsa-pkcs1.pem")}); err != nil {
			t.Errorf("the key given, with an agent holding another: %v", err)
		}
		if a.open.Load() != 0 {
			t.Errorf("the agent was asked although a key was given")
		}
	})

	t.Run("a dial that was cancelled already lets the agent go", func(t *testing.T) {
		a := startAgent(t, known)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		host, port, _ := net.SplitHostPort(srv.addr)
		_, err := Dial(ctx, Target{Host: host, Port: mustPort(t, port), User: "root", Insecure: true, Timeout: time.Second})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("got %v, want the cancellation", err)
		}
		eventually(t, agentClosed, func() bool { return a.open.Load() == 0 })
	})
}

func mustPort(t *testing.T, port string) int {
	t.Helper()
	p, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
