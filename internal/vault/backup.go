package vault

import (
	"crypto/rand"
	"errors"
	"os"

	"golang.org/x/crypto/argon2"
)

const backupMagic = "COFREBK1"

var ErrBadPassphrase = errors.New("senha do backup errada ou arquivo corrompido")

func backupKey(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 4, 32)
}

// writeBackup: magic | salt(16) | vault blob encrypted under the derived key.
func writeBackup(path, passphrase string, d *Data) error {
	if len(passphrase) < 10 {
		return errors.New("use uma senha de backup com pelo menos 10 caracteres")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	blob, err := encrypt(backupKey(passphrase, salt), d)
	if err != nil {
		return err
	}
	out := append(append([]byte(backupMagic), salt...), blob...)
	return os.WriteFile(path, out, 0o600)
}

func readBackup(path, passphrase string) (*Data, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < len(backupMagic)+16 || string(b[:len(backupMagic)]) != backupMagic {
		return nil, ErrBadPassphrase
	}
	salt := b[len(backupMagic) : len(backupMagic)+16]
	d, err := decrypt(backupKey(passphrase, salt), b[len(backupMagic)+16:])
	if err != nil {
		return nil, ErrBadPassphrase
	}
	return d, nil
}
