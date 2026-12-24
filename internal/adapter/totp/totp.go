// Package totp implements Filebox's RFC 6238 authenticator profile.
package totp

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/pquerna/otp/hotp"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
)

type TOTP struct{}

var _ app.TOTP = TOTP{}

func New() TOTP { return TOTP{} }

func (TOTP) NewSecret() ([]byte, error) {
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("generate TOTP secret: %w", err)
	}
	return secret, nil
}

func (TOTP) Encode(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

func (t TOTP) URI(secret []byte, account string) string {
	label := strings.ReplaceAll(url.QueryEscape(account), "+", "%20")
	return "otpauth://totp/Filebox:" + label + "?secret=" + t.Encode(secret) + "&issuer=Filebox&algorithm=SHA1&digits=6&period=30"
}

func (t TOTP) Match(secret []byte, code string, at time.Time) (int64, bool) {
	if len(secret) == 0 || len(code) != 6 || at.Unix() < 0 {
		return 0, false
	}
	encoded := t.Encode(secret)
	current := at.Unix() / 30
	var matched, offset int
	// Check all three counters, preferring the latest in case of a collision.
	for delta := -1; delta <= 1; delta++ {
		step := current + int64(delta)
		expected, err := hotp.GenerateCode(encoded, uint64(step))
		if err != nil {
			return 0, false
		}
		equal := subtle.ConstantTimeCompare([]byte(expected), []byte(code))
		if step < 0 {
			equal = 0
		}
		offset = subtle.ConstantTimeSelect(equal, delta, offset)
		matched |= equal
	}
	if matched == 0 {
		return 0, false
	}
	return current + int64(offset), true
}
