package install

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
)

// certSerial returns the root's serial in the hex form certutil accepts.
func certSerial(rootPEM []byte) (string, error) {
	b, _ := pem.Decode(rootPEM)
	if b == nil {
		return "", errors.New("bad PEM")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(c.SerialNumber.Bytes()), nil
}
