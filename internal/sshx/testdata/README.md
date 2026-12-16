# Private key fixtures

Throwaway keys made for the tests in `../key_test.go`. They are in no way
secret and unlock nothing. The passphrase of every encrypted file is
`test-passphrase`; the comment, where the format has one, is `frpdeck-test`.

| file | written by | format |
| --- | --- | --- |
| `rsa-pkcs1.pem` | `ssh-keygen -t rsa -m PEM` | PEM, PKCS#1: the `.pem` AWS, Aliyun and Tencent Cloud hand out |
| `rsa-pkcs1-aes256.pem` | `ssh-keygen -m PEM -Z aes256-cbc` | PEM, PKCS#1, DEK-Info |
| `ec-sec1.pem`, `ec-sec1-aes128.pem` | `ssh-keygen -t ecdsa -m PEM` | PEM, SEC1, plain and DEK-Info |
| `rsa-openssh.pem`, `ed25519-openssh.pem`, `ed25519-enc.pem` | `ssh-keygen` | OpenSSH, plain and passphrase |
| `rsa-pkcs8.pem`, `ec-pkcs8.pem`, `ed25519-pkcs8.pem` | `openssl genpkey` | PEM, PKCS#8 |
| `ec-pkcs8-enc.pem`, `rsa-pkcs8-enc-*.pem` | `openssl genpkey -aes-256-cbc`, `openssl pkcs8 -topk8` | PEM, PKCS#8 encrypted with PBES2: AES-128/192/256-CBC and 3DES-CBC, HMAC-SHA-1 and SHA-2 |

`*.pub` is the public line `ssh-keygen -y` reads from its key. `certificate.pem`,
`public-key.pem`, `authorized_keys.pub`, `putty.ppk`, `binary.der`,
`truncated.pem` and `not-a-key.txt` are not private keys at all.
