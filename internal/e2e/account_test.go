package e2e

import (
	"bytes"
	"testing"
)

// user is an account as its owner uses it.
type user struct {
	s             *server
	nick, pass    string
	id, key       string // key is the Filebox recovery key
	token         string
	app           *authenticator
	recoveryCodes []string

	signupStatus, signupToken string
}

// register creates an account and, when the policy allows it, signs in.
func (s *server) register(nick string) *user {
	s.t.Helper()
	return s.registerWith(nick, "")
}

func (s *server) registerWith(nick, invite string) *user {
	s.t.Helper()
	u := &user{s: s, nick: nick, pass: "password of " + nick}
	s.secret("password", u.pass)
	body := obj{"nickname": nick, "password": u.pass}
	if invite != "" {
		body["invite_code"] = invite
	}
	r := s.do("POST", "/v1/auth/register", "", body).want(201)
	u.id, u.key, u.signupStatus = r.str("id"), r.str("recovery_key"), r.str("status")
	if u.signupStatus == "enrollment_required" {
		u.signupToken = r.str("challenge_token")
		return u
	}
	u.login()
	return u
}

func (s *server) admin() *user {
	s.t.Helper()
	u := &user{s: s, nick: adminNick, pass: adminPass}
	u.login()
	u.id = u.me().str("id")
	return u
}

func (u *user) tryLogin() response {
	u.s.t.Helper()
	return u.s.do("POST", "/v1/auth/login", "", obj{"nickname": u.nick, "password": u.pass})
}

// login signs in without a second factor.
func (u *user) login() {
	u.s.t.Helper()
	r := u.tryLogin().want(200)
	if r.json["status"] != "authenticated" {
		u.s.t.Fatalf("login of %s: %s", u.nick, r.body)
	}
	u.token = r.str("access_token")
}

// challenge signs in with the password and returns the token of the next step.
func (u *user) challenge(status string) string {
	u.s.t.Helper()
	r := u.tryLogin().want(200)
	if r.json["status"] != status {
		u.s.t.Fatalf("login of %s: %s, want %s", u.nick, r.body, status)
	}
	return r.keys("status", "challenge_token", "expires_in").str("challenge_token")
}

func (s *server) verify(challenge, code string) response {
	s.t.Helper()
	return s.do("POST", "/v1/auth/mfa/verify", "", obj{"challenge_token": challenge, "code": code})
}

// loginMFA signs in with the password and the next code of the authenticator.
func (u *user) loginMFA() {
	u.s.t.Helper()
	u.token = u.s.verify(u.challenge("mfa_required"), u.app.code(u.s.t)).want(200).str("access_token")
}

type enrollment struct {
	id, uri, challenge string
	app                *authenticator
}

// beginEnrollment starts configuring an authenticator with the session (fields has the password
// and the code) or, when fields has a challenge, without one.
func (u *user) beginEnrollment(fields obj) enrollment {
	u.s.t.Helper()
	token := u.token
	challenge, _ := fields["challenge_token"].(string)
	if challenge != "" {
		token = ""
	}
	r := u.s.do("POST", "/v1/auth/mfa/enroll/start", token, fields).want(200).
		keys("enrollment_id", "secret", "otpauth_uri", "issuer", "account", "expires_in")
	return enrollment{r.str("enrollment_id"), r.str("otpauth_uri"), challenge, &authenticator{secret: r.str("secret")}}
}

func (u *user) tryConfirm(e enrollment, code string) response {
	u.s.t.Helper()
	body, token := obj{"enrollment_id": e.id, "code": code}, u.token
	if e.challenge != "" {
		body["challenge_token"], token = e.challenge, ""
	}
	return u.s.do("POST", "/v1/auth/mfa/enroll/confirm", token, body)
}

func (u *user) confirm(e enrollment) {
	u.s.t.Helper()
	u.activated(e, u.tryConfirm(e, e.app.code(u.s.t)))
}

// activated takes over the session, the codes and the authenticator of a confirmation.
func (u *user) activated(e enrollment, r response) {
	u.s.t.Helper()
	r.want(200).keys("status", "access_token", "token_type", "expires_at", "recovery_codes")
	u.app, u.token, u.recoveryCodes = e.app, r.str("access_token"), codesOf(r)
}

func codesOf(r response) []string {
	r.t.Helper()
	list, _ := r.json["recovery_codes"].([]any)
	if len(list) != 10 {
		r.t.Fatalf("%s: %d recovery codes, want 10", r.what, len(list))
	}
	var codes []string
	for _, c := range list {
		codes = append(codes, c.(string))
	}
	return codes
}

// enroll activates a second factor for a signed-in account.
func (u *user) enroll() {
	u.s.t.Helper()
	u.confirm(u.beginEnrollment(obj{"password": u.pass}))
}

func (u *user) do(method, path string, body any, header ...string) response {
	u.s.t.Helper()
	return u.s.do(method, path, u.token, body, header...)
}

func (u *user) me() response {
	u.s.t.Helper()
	return u.do("GET", "/v1/me", nil).want(200)
}

func (u *user) mfa() obj {
	u.s.t.Helper()
	return u.me().json["mfa"].(obj)
}

// ended requires the session token to be revoked.
func (s *server) ended(token string) {
	s.t.Helper()
	s.do("GET", "/v1/documents", token, nil).problem(401, "unauthorized")
}

func (u *user) upload(name string, data []byte) string {
	u.s.t.Helper()
	u.s.secret("file name", name)
	return u.do("POST", "/v1/documents?name="+escape(name), data).want(201).str("id")
}

func (u *user) holds(id string, want []byte) {
	u.s.t.Helper()
	if r := u.do("GET", "/v1/documents/"+id+"/content", nil).want(200); !bytes.Equal(r.body, want) {
		u.s.t.Fatalf("document %s: %d bytes that differ from the %d stored", id, len(r.body), len(want))
	}
}

func (u *user) documents() []obj {
	u.s.t.Helper()
	return u.do("GET", "/v1/documents", nil).want(200).items()
}

func (u *user) ticket(id string) string {
	u.s.t.Helper()
	return u.do("POST", "/v1/documents/"+id+"/download-ticket", nil).want(201).str("url")
}

func mustEqual[T comparable](t *testing.T, what string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s: %v, want %v", what, got, want)
	}
}
