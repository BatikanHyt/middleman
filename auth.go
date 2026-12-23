package middleman

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/batikanhyt/middleman/message"
)

var errCredentials = errors.New("middleman: wrong or missing proxy credentials")

// BasicAuth returns a function for Config.Authenticate that accepts the given
// users, as a map from name to password.
func BasicAuth(users map[string]string) func(*message.Request) (user string, err error) {
	hashes := make(map[string][32]byte, len(users))
	for name, password := range users {
		hashes[name] = sha256.Sum256([]byte(password))
	}
	return func(r *message.Request) (string, error) {
		scheme, encoded, _ := strings.Cut(r.Header.Get("Proxy-Authorization"), " ")
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil || !strings.EqualFold(scheme, "Basic") {
			return "", errCredentials
		}
		name, password, _ := strings.Cut(string(decoded), ":")
		got := sha256.Sum256([]byte(password))
		// Compare for unknown names too, so that timing does not reveal them.
		want, known := hashes[name]
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 || !known {
			return "", errCredentials
		}
		return name, nil
	}
}
