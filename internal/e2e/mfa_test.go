package e2e

import (
	"bytes"
	"encoding/base32"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

var sample = []byte("conteúdo conhecido do documento\n" + strings.Repeat("filebox ", 4000))

// downgrade gives the database of a stopped server the schema of version 4, the last one before
// the second factor. The rows are the real ones.
func (s *server) downgrade() {
	s.t.Helper()
	path := filepath.Join(s.dir, "filebox.db")
	old := openDB(s.t, path+".v4")
	defer old.Close()
	run := func(q string) {
		s.t.Helper()
		if _, err := old.Exec(q); err != nil {
			s.t.Fatal(err)
		}
	}
	for _, name := range []string{"0001_init", "0002_roles_invites", "0003_recovery_dedup", "0004_conversions"} {
		b, err := os.ReadFile("../adapter/sqlite/migrations/" + name + ".sql")
		if err != nil {
			s.t.Fatal(err)
		}
		run(string(b))
	}
	run("PRAGMA user_version = 4")
	run("ATTACH '" + strings.ReplaceAll(path, "'", "''") + "' AS new")
	for _, table := range [][2]string{
		{"users", "id,nickname,password_hash,wrapped_key,created_at,role,max_documents,recovery_wrapped_key"},
		{"documents", "id,owner_id,sealed_meta,size,compressed_size,stored_size,created_at,blob_id,dedup_key"},
		{"invites", "id,code_hash,created_by,created_at,expires_at,used_by,used_at,revoked_at"},
	} {
		run(fmt.Sprintf("INSERT INTO main.%s(%s) SELECT %s FROM new.%s", table[0], table[1], table[1], table[0]))
	}
	run("DETACH new")
	old.Close()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
			s.t.Fatal(err)
		}
	}
	if err := os.Rename(path+".v4", path); err != nil {
		s.t.Fatal(err)
	}
}

// T01. Not provable here: a database written by the previous release itself (A6 rehearses it).
// Unit: sqlite TestT01AccountsMigrationFromV4, TestMigrationFromV03AndInterruptedConversion.
func TestT01_MigrationKeepsAccountsOptional(t *testing.T) {
	t.Parallel()
	s := start(t)
	ana, bia := s.register("ana"), s.register("bia")
	doc := ana.upload("contrato antigo.txt", sample)
	other := bia.upload("outro.bin", []byte{0, 1, 2, 255})
	admin := s.admin()
	admin.do("PATCH", "/v1/admin/users/"+ana.id, obj{"max_documents": 7}).want(200)
	adminDoc := admin.upload("do admin.txt", []byte("admin"))
	invite := admin.do("POST", "/v1/admin/invites", nil).want(201).str("code")
	before := ana.do("GET", "/v1/documents/"+doc, nil).want(200)
	s.stop()
	s.downgrade()

	check := func(stage string) {
		t.Helper()
		for _, u := range []*user{ana, bia, admin} {
			u.login()
			if m := u.mfa(); m["required"] != false || m["enabled"] != false {
				t.Fatalf("%s: second factor of %s: %v", stage, u.nick, m)
			}
		}
		me := ana.me()
		if me.json["role"] != "user" || me.json["max_documents"] != 7.0 || me.str("id") != ana.id {
			t.Fatalf("%s: %s", stage, me.body)
		}
		if r := bia.me(); r.json["max_documents"] != 50.0 {
			t.Fatalf("%s: default quota: %s", stage, r.body)
		}
		if r := admin.me(); r.json["role"] != "admin" {
			t.Fatalf("%s: %s", stage, r.body)
		}
		ana.holds(doc, sample)
		bia.holds(other, []byte{0, 1, 2, 255})
		admin.holds(adminDoc, []byte("admin"))
		if after := ana.do("GET", "/v1/documents/"+doc, nil).want(200); !bytes.Equal(before.body, after.body) {
			t.Fatalf("%s: metadata %s, was %s", stage, after.body, before.body)
		}
		if v := s.count("PRAGMA user_version"); v < 6 {
			t.Fatalf("%s: schema version %d", stage, v)
		}
	}
	s.restart(mfaKey(1), enrollmentOn, remindersOn)
	check("first start")
	mustEqual[any](t, "reminder of an account from before the migration", ana.mfa()["reminder_due"], true)
	s.restart()
	check("second start")
	s.restart(newMustOn)
	check("after the cutoff")
	// An invite from before the migration still works, for an account that is new.
	mustEqual(t, "account created after the cutoff", s.registerWith("nova", invite).signupStatus, "enrollment_required")
}

// T02. Not provable here: a registration in flight while the cutoff starts, because that only
// happens before the server listens. Unit: sqlite TestT02SignupCutoff, app TestSignupCutoff and
// TestAdminPolicy.
func TestT02_CutoffFollowsCreation(t *testing.T) {
	t.Parallel()
	s := start(t, inviteOnly, mfaKey(1), enrollmentOn)
	admin := s.admin()
	var invites []string
	for range 4 {
		invites = append(invites, admin.do("POST", "/v1/admin/invites", nil).want(201).str("code"))
	}
	before := s.registerWith("antes", invites[0])
	mustEqual(t, "before the cutoff", before.signupStatus, "registered")

	s.refuses(newMustOn, enrollmentOff)
	s.restart(newMustOn)
	after := s.registerWith("depois", invites[1])
	mustEqual(t, "old invite after the cutoff", after.signupStatus, "enrollment_required")
	before.login()
	mustEqual[any](t, "requirement of an account from before", before.mfa()["required"], false)

	// Turning the variable off does not undo the cutoff.
	s.restart(newMustOff)
	mustEqual(t, "after turning the variable off", s.registerWith("ainda", invites[2]).signupStatus, "enrollment_required")
	after.challenge("enrollment_required")

	// With enrollment paused nobody could comply: registration stops, keeping the invite.
	s.restart(enrollmentOff)
	paused := obj{"nickname": "pausado", "password": "password x", "invite_code": invites[3]}
	s.do("POST", "/v1/auth/register", "", paused).problem(503, "enrollment_unavailable")
	after.tryLogin().problem(503, "enrollment_unavailable")
	before.login()
	s.restart(enrollmentOn)
	s.do("POST", "/v1/auth/register", "", paused).want(201)
	paused["nickname"] = "repetido"
	s.do("POST", "/v1/auth/register", "", paused).problem(400, "invalid_invite")

	// Phase 3: the existing administrator, a promoted user and a new administrator.
	s.restart(adminMustOn)
	admin.challenge("enrollment_required")
	s.restart("FILEBOX_ADMIN_NICKNAME=antes")
	promoted := before.challenge("enrollment_required")
	s.do("GET", "/v1/admin/users", promoted, nil).problem(401, "unauthorized")
	before.confirm(before.beginEnrollment(obj{"challenge_token": promoted}))
	before.do("GET", "/v1/admin/users", nil).want(200)
	before.do("POST", "/v1/me/mfa/disable", obj{"password": before.pass, "code": before.recoveryCodes[0]}).
		problem(403, "mfa_required_by_policy")
	s.restart("FILEBOX_ADMIN_NICKNAME=novo-admin")
	(&user{s: s, nick: "novo-admin", pass: adminPass}).challenge("enrollment_required")
	before.challenge("mfa_required")
}

// T03. Not provable here: the ten minutes of the pending enrollment. Unit: memstore
// TestEnrollmentReplacementIsolationAndExpiry, app TestInterruptedRegistration.
func TestT03_InterruptedSignup(t *testing.T) {
	t.Parallel()
	s := start(t, inviteOnly, mfaKey(1), enrollmentOn, newMustOn)
	admin := &user{s: s, nick: adminNick, pass: adminPass}
	admin.confirm(admin.beginEnrollment(obj{"challenge_token": admin.challenge("enrollment_required")}))
	invite := admin.do("POST", "/v1/admin/invites", nil).want(201).str("code")

	u := s.registerWith("nova", invite)
	abandoned := u.beginEnrollment(obj{"challenge_token": u.signupToken})
	s.restart()
	u.tryConfirm(abandoned, abandoned.app.code(t)).problem(410, "challenge_expired")

	first := u.challenge("enrollment_required")
	s.do("GET", "/v1/documents", first, nil).problem(401, "unauthorized")
	old := u.beginEnrollment(obj{"challenge_token": first})
	next := u.beginEnrollment(obj{"challenge_token": u.challenge("enrollment_required")})
	if old.id == next.id || old.app.secret == next.app.secret {
		t.Fatal("a new configuration repeats the previous one")
	}
	u.tryConfirm(old, old.app.code(t)).problem(410, "challenge_expired")
	u.confirm(next)
	u.holds(u.upload("depois.txt", sample), sample)
	if m := u.mfa(); m["enabled"] != true || m["required"] != true || m["can_disable"] != false {
		t.Errorf("second factor: %v", m)
	}
	mustEqual(t, "invites used", s.count(`SELECT count(*) FROM invites WHERE used_at IS NOT NULL`), 1)
	u.challenge("mfa_required")
}

// T06.
func TestT06_OptionalActivation(t *testing.T) {
	t.Parallel()
	s := start(t, mfaKey(1), enrollmentOn, remindersOn)
	u := s.register("ana")
	doc := u.upload("meu arquivo.txt", sample)
	if m := u.mfa(); m["available"] != true || m["reminder_due"] != true || m["confirmed_at"] != nil || m["recovery_codes_remaining"] != nil {
		t.Fatalf("before activation: %v", m)
	}
	elsewhere := u.token
	u.login()
	current, ticket := u.token, u.ticket(doc)

	u.do("POST", "/v1/auth/mfa/enroll/start", obj{"password": "wrong password"}).problem(401, "invalid_credentials")
	u.do("POST", "/v1/auth/mfa/enroll/start", obj{}).problem(400, "invalid_request")
	e := u.beginEnrollment(obj{"password": u.pass})
	code := e.app.code(t)
	u.activated(e, u.tryConfirm(e, code))
	s.ended(current)
	s.ended(elsewhere)
	s.do("GET", ticket, "", nil).problem(404, "not_found")
	u.holds(doc, sample)
	if m := u.mfa(); m["enabled"] != true || m["required"] != false || m["can_disable"] != true ||
		m["reminder_due"] != false || m["recovery_codes_remaining"] != 10.0 || m["confirmed_at"] == nil {
		t.Errorf("after activation: %v", m)
	}

	challenge := u.challenge("mfa_required")
	s.verify(challenge, code).problem(422, "invalid_code") // the activation used it
	v := s.verify(challenge, u.app.code(t)).want(200).
		keys("status", "access_token", "token_type", "expires_at", "recovery_code_used")
	mustEqual[any](t, "recovery_code_used", v.json["recovery_code_used"], false)
	s.verify(challenge, u.app.code(t)).problem(410, "challenge_expired")
	u.token = v.str("access_token")
	u.holds(doc, sample)

	// Snoozing is per account and the server picks the date.
	b := s.register("bia")
	at, err := time.Parse(time.RFC3339, b.do("POST", "/v1/me/mfa/reminder/snooze", nil).want(200).str("remind_after"))
	if d := time.Until(at) - 7*24*time.Hour; err != nil || d.Abs() > time.Minute {
		t.Errorf("reminder postponed to %v (%v)", at, err)
	}
	b.login()
	mustEqual[any](t, "reminder right after being postponed", b.mfa()["reminder_due"], false)
}

// T07.
func TestT07_ChallengesAuthoriseNothing(t *testing.T) {
	t.Parallel()
	s := start(t, mfaKey(1), enrollmentOn)
	free, protected := s.register("livre"), s.register("protegida")
	doc := protected.upload("alvo.txt", sample)
	protected.enroll()
	s.restart(newMustOn)
	pending := s.register("pendente")

	free.tryLogin().want(200).keys("status", "access_token", "token_type", "expires_at")
	free.login()
	verify, enroll := protected.challenge("mfa_required"), pending.challenge("enrollment_required")
	for _, nick := range []string{protected.nick, "ninguem"} { // the state is private until the password is right
		s.do("POST", "/v1/auth/login", "", obj{"nickname": nick, "password": "wrong password"}).problem(401, "invalid_credentials")
	}

	common, admin := contractRoutes(t)
	for _, r := range append(common, admin...) {
		if strings.HasPrefix(r.path, "/v1/admin/users/{id}") && r.method != "PATCH" {
			continue // ADM01
		}
		for _, token := range []string{verify, enroll, pending.signupToken, "", "x"} {
			s.do(r.method, r.fill(doc, doc), token, r.body()).problem(401, "unauthorized")
		}
	}

	// Each challenge is only good for its own step, and enrollment ids are not shared.
	s.do("POST", "/v1/auth/mfa/enroll/start", "", obj{"challenge_token": verify}).problem(410, "challenge_expired")
	s.verify(enroll, "123456").problem(410, "challenge_expired")
	s.verify(free.token, "123456").problem(410, "challenge_expired")
	e := pending.beginEnrollment(obj{"challenge_token": enroll})
	free.tryConfirm(enrollment{id: e.id}, e.app.code(t)).problem(410, "challenge_expired")
	free.tryConfirm(enrollment{id: e.id, challenge: verify}, e.app.code(t)).problem(410, "challenge_expired")

	// None of that used the challenges up.
	protected.token = s.verify(verify, protected.app.code(t)).want(200).str("access_token")
	protected.holds(doc, sample)
	pending.confirm(pending.beginEnrollment(obj{"challenge_token": enroll}))
	mustEqual(t, "documents of a new account", len(pending.documents()), 0)
}

// T08. Not provable here: the RFC 6238 vectors and the exact turn of the interval. Unit: totp
// TestRFC6238SHA1 and TestMatchWindow.
func TestT08_CodeWindowAndReuse(t *testing.T) {
	t.Parallel()
	s := start(t, mfaKey(1), enrollmentOn)

	// A code that starts with zero, sent in its own interval.
	zero := s.register("zero.a_b-c")
	for try := 0; ; try++ {
		if try == 300 {
			t.Fatal("no code with a leading zero")
		}
		settle()
		e := zero.beginEnrollment(obj{"password": zero.pass})
		uri, err := url.Parse(e.uri)
		if err != nil || uri.Scheme != "otpauth" || uri.Host != "totp" || uri.Path != "/Filebox:"+zero.nick ||
			uri.Query().Get("secret") != e.app.secret || uri.Query().Get("issuer") != "Filebox" {
			t.Fatalf("provisioning URI (%v) differs from the manual key", err)
		}
		if raw, err := base32.StdEncoding.DecodeString(e.app.secret); err != nil || len(raw) != 20 {
			t.Fatalf("secret of %d bytes, %v", len(raw), err)
		}
		if code := codeAt(t, e.app.secret, currentStep()); code[0] == '0' {
			zero.tryConfirm(e, code[1:]).problem(422, "invalid_code")
			zero.tryConfirm(e, code).want(200)
			break
		}
	}

	u := s.register("ana")
	settle()
	now := currentStep()
	e := u.beginEnrollment(obj{"password": u.pass})
	u.tryConfirm(e, codeAt(t, e.app.secret, now-2)).problem(422, "invalid_code")
	u.tryConfirm(e, codeAt(t, e.app.secret, now+3)).problem(422, "invalid_code")
	u.activated(e, u.tryConfirm(e, codeAt(t, e.app.secret, now-1))) // one interval late
	s.verify(u.challenge("mfa_required"), codeAt(t, u.app.secret, now-1)).problem(422, "invalid_code")
	s.verify(u.challenge("mfa_required"), codeAt(t, u.app.secret, now+1)).want(200) // one early
	challenge := u.challenge("mfa_required")
	s.verify(challenge, codeAt(t, u.app.secret, now)).problem(422, "invalid_code") // before the last accepted
	s.restart()
	s.verify(challenge, u.recoveryCodes[0]).problem(410, "challenge_expired")
	challenge = u.challenge("mfa_required")
	for _, code := range []string{codeAt(t, u.app.secret, now+1), codeAt(t, u.app.secret, now), "12345", "１２３４５６"} {
		s.verify(challenge, code).problem(422, "invalid_code")
	}
	s.verify(challenge, "").problem(400, "invalid_request")
	s.verify(challenge, u.recoveryCodes[0]).want(200)
}

// T09. Unit: sqlite TestT09SingleUse, app TestConcurrentProofs.
func TestT09_ConcurrentProofs(t *testing.T) {
	t.Parallel()
	s := start(t, mfaKey(1), enrollmentOn)
	u := s.register("ana")

	// The same confirmation several times at once activates once.
	settle()
	e := u.beginEnrollment(obj{"password": u.pass})
	code := e.app.code(t)
	won := 0
	for _, r := range s.together(6, func(int) (response, error) {
		return s.send("POST", "/v1/auth/mfa/enroll/confirm", u.token, obj{"enrollment_id": e.id, "code": code})
	}) {
		switch {
		case r.status == 200:
			won++
			u.activated(e, r)
		case !r.isProblem(401, "unauthorized") && !r.isProblem(410, "challenge_expired") && !r.isProblem(409, "mfa_already_enabled"):
			t.Fatalf("activation race: %d %s", r.status, r.body)
		}
	}
	mustEqual(t, "activations", won, 1)
	mustEqual(t, "factors", s.count(`SELECT count(*) FROM mfa_factors`), 1)

	race := func(name, code string) {
		t.Helper()
		var challenges []string
		for range 3 {
			challenges = append(challenges, u.challenge("mfa_required"))
		}
		rs := s.together(len(challenges), func(i int) (response, error) {
			return s.send("POST", "/v1/auth/mfa/verify", "", obj{"challenge_token": challenges[i], "code": code})
		})
		if n := statuses(rs); n[200] != 1 || n[422] != 2 {
			t.Fatalf("%s race: %v, want one 200 and two 422", name, n)
		}
	}
	settle()
	race("TOTP", u.app.code(t))
	race("recovery code", u.recoveryCodes[0])
	mustEqual[any](t, "recovery codes left", u.mfa()["recovery_codes_remaining"], 9.0)

	// One challenge with different valid proofs gives one session and uses one proof.
	challenge := u.challenge("mfa_required")
	rs := s.together(4, func(i int) (response, error) {
		return s.send("POST", "/v1/auth/mfa/verify", "", obj{"challenge_token": challenge, "code": u.recoveryCodes[i+1]})
	})
	if n := statuses(rs); n[200] != 1 || n[410] != 3 {
		t.Fatalf("one challenge, several proofs: %v", n)
	}
	mustEqual[any](t, "recovery codes left", u.mfa()["recovery_codes_remaining"], 8.0)
}

// T10. Not provable here: expiry after five minutes, the end of the lock-out and the global
// limit of challenges. Unit: app TestChallengeLimits, TestEnrollmentLimits and
// TestIndependentCounters, memstore TestChallengeLimitsAndWipe.
func TestT10_ChallengeLimits(t *testing.T) {
	t.Parallel()
	s := start(t, mfaKey(1), enrollmentOn)
	u := s.register("ana")
	u.enroll()

	// An account keeps three challenges: the fourth cancels the oldest.
	first := u.challenge("mfa_required")
	var last string
	for range 3 {
		last = u.challenge("mfa_required")
	}
	s.verify(first, u.app.wrongCode(t)).problem(410, "challenge_expired")

	for range 5 {
		s.verify(last, u.app.wrongCode(t)).problem(422, "invalid_code")
	}
	s.verify(last, u.app.wrongCode(t)).problem(410, "challenge_expired")
	// The password still works, but neither it nor a new challenge resets the lock.
	again := u.challenge("mfa_required")
	for _, code := range []string{u.app.code(t), u.recoveryCodes[0]} {
		r := s.verify(again, code).problem(429, "too_many_attempts")
		if n, err := strconv.Atoi(r.header.Get("Retry-After")); err != nil || n < 1 || n > 60 {
			t.Errorf("Retry-After %q", r.header.Get("Retry-After"))
		}
	}
	u.holds(u.upload("sessão aberta.txt", sample), sample) // the open session goes on
	mustEqual[any](t, "recovery codes left after a locked attempt", u.mfa()["recovery_codes_remaining"], 10.0)
	b := s.register("bia") // another account is not affected
	b.enroll()
	b.loginMFA()

	// By client address, apart from the limit of the passwords.
	s = start(t, mfaKey(1), enrollmentOn, "FILEBOX_AUTH_RATE_LIMIT_PER_MIN=1", "FILEBOX_AUTH_RATE_LIMIT_BURST=3")
	limited := 0
	for range 14 {
		r := s.verify("unknown", "123456")
		if !r.isProblem(429, "too_many_requests") {
			r.problem(410, "challenge_expired")
			continue
		}
		limited++
		if n, err := strconv.Atoi(r.header.Get("Retry-After")); err != nil || n < 1 {
			t.Errorf("Retry-After %q", r.header.Get("Retry-After"))
		}
	}
	mustEqual(t, "of 14 codes, limited by address", limited, 4)
	s.do("POST", "/v1/auth/reauthenticate", "", obj{}).problem(429, "too_many_requests")
	s.admin()
}

// T11. Unit: app TestCredentialChangesWithFactor.
func TestT11_PasswordChangesKeepFactorAndDocuments(t *testing.T) {
	t.Parallel()
	s := start(t, mfaKey(1), enrollmentOn)
	u := s.register("ana")
	doc := u.upload("original.bin", sample)
	u.enroll()
	ticket, session, challenge := u.ticket(doc), u.token, u.challenge("mfa_required")
	recovery := func(key, password string) response {
		t.Helper()
		s.secret("password", password)
		return s.do("POST", "/v1/auth/recover", "", obj{"nickname": u.nick, "recovery_key": key, "new_password": password})
	}

	oldKey, oldPass := u.key, u.pass
	u.pass = "recovered password"
	u.key = recovery(oldKey, u.pass).want(200).keys("recovery_key").str("recovery_key")
	s.ended(session)
	s.do("GET", ticket, "", nil).problem(404, "not_found")
	s.verify(challenge, u.recoveryCodes[9]).problem(410, "challenge_expired")
	s.do("POST", "/v1/auth/login", "", obj{"nickname": u.nick, "password": oldPass}).problem(401, "invalid_credentials")
	recovery(oldKey, "other password").problem(401, "invalid_credentials")
	u.loginMFA()
	u.holds(doc, sample)
	if m := u.mfa(); m["enabled"] != true || m["recovery_codes_remaining"] != 10.0 {
		t.Errorf("after recovery: %v", m)
	}

	// So does confirming who is there, which a wrong password does not end.
	reauth := "/v1/auth/reauthenticate"
	u.do("POST", reauth, obj{"password": u.pass}).problem(403, "mfa_code_required")
	u.do("POST", reauth, obj{"password": "wrong password", "code": u.recoveryCodes[4]}).problem(401, "invalid_credentials")
	until, err := time.Parse(time.RFC3339, u.do("POST", reauth, obj{"password": u.pass, "code": u.recoveryCodes[4]}).want(200).str("valid_until"))
	if d := time.Until(until) - 5*time.Minute; err != nil || d.Abs() > 10*time.Second {
		t.Errorf("reauthenticated until %v (%v)", until, err)
	}

	// Changing the password and the recovery key needs the factor too.
	other := s.verify(u.challenge("mfa_required"), u.recoveryCodes[0]).want(200).str("access_token")
	change := obj{"current_password": u.pass, "new_password": "third password"}
	u.do("POST", "/v1/me/password", change).problem(403, "mfa_code_required")
	change["code"] = u.recoveryCodes[0]
	u.do("POST", "/v1/me/password", change).problem(422, "invalid_code")
	change["code"] = u.recoveryCodes[1]
	u.do("POST", "/v1/me/password", change).want(204)
	u.pass = "third password"
	s.ended(other)
	u.holds(doc, sample)
	u.do("POST", "/v1/me/recovery-key", obj{"password": u.pass}).problem(403, "mfa_code_required")
	newKey := u.do("POST", "/v1/me/recovery-key", obj{"password": u.pass, "code": u.recoveryCodes[2]}).want(201).str("recovery_key")
	recovery(u.key, u.pass).problem(401, "invalid_credentials")
	recovery(newKey, u.pass).want(200)
	u.token = s.verify(u.challenge("mfa_required"), u.recoveryCodes[3]).want(200).str("access_token")
	u.holds(doc, sample)
}

// T12. Not provable here: the end of the ten minutes in which a recovery code also authorises
// the replacement. Unit: app TestRecoveryCodeAndReplacement and TestDisable.
func TestT12_LostDeviceReplacementAndDisable(t *testing.T) {
	t.Parallel()
	s := start(t, mfaKey(1), enrollmentOn, remindersOn)
	u := s.register("ana")
	doc := u.upload("a.txt", sample)
	u.enroll()
	active := u.token
	u.do("POST", "/v1/auth/mfa/enroll/start", obj{"password": u.pass}).problem(403, "mfa_code_required")

	typed := strings.ToLower(strings.ReplaceAll(u.recoveryCodes[0], "-", " ")) // as people type it
	r := s.verify(u.challenge("mfa_required"), typed).want(200)
	if r.json["recovery_code_used"] != true || r.json["recovery_codes_remaining"] != 9.0 {
		t.Fatalf("login with a recovery code: %s", r.body)
	}
	s.verify(u.challenge("mfa_required"), u.recoveryCodes[0]).problem(422, "invalid_code")
	u.token = r.str("access_token")
	old, oldCodes, lost := u.app, u.recoveryCodes, u.token
	e := u.beginEnrollment(obj{"password": u.pass})
	s.verify(u.challenge("mfa_required"), old.code(t)).want(200) // valid until the new one is confirmed
	u.confirm(e)
	s.ended(lost)
	s.ended(active)
	challenge := u.challenge("mfa_required")
	s.verify(challenge, codeAt(t, old.secret, currentStep()+1)).problem(422, "invalid_code")
	s.verify(challenge, oldCodes[1]).problem(422, "invalid_code")
	u.token = s.verify(challenge, u.app.code(t)).want(200).str("access_token")
	u.holds(doc, sample)

	regenerate, disable := "/v1/me/mfa/recovery-codes/regenerate", "/v1/me/mfa/disable"
	previous := u.recoveryCodes
	u.do("POST", regenerate, obj{"password": u.pass}).problem(403, "mfa_code_required")
	u.do("POST", regenerate, obj{"password": "wrong password", "code": previous[0]}).problem(401, "invalid_credentials")
	u.recoveryCodes = codesOf(u.do("POST", regenerate, obj{"password": u.pass, "code": previous[0]}).want(201).keys("recovery_codes"))
	s.verify(u.challenge("mfa_required"), previous[1]).problem(422, "invalid_code")

	other := s.verify(u.challenge("mfa_required"), u.recoveryCodes[0]).want(200).str("access_token")
	u.do("POST", disable, obj{"password": u.pass}).problem(403, "mfa_code_required")
	u.do("POST", disable, obj{"password": u.pass, "code": previous[2]}).problem(422, "invalid_code")
	u.do("POST", disable, obj{"password": u.pass, "code": u.recoveryCodes[1]}).want(204)
	s.ended(other)
	u.holds(doc, sample) // the current session stays
	if m := u.mfa(); m["enabled"] != false || m["reminder_due"] != false || m["recovery_codes_remaining"] != nil {
		t.Errorf("after disabling: %v", m)
	}
	for _, path := range []string{disable, regenerate} {
		u.do("POST", path, obj{"password": u.pass, "code": u.recoveryCodes[2]}).problem(409, "mfa_not_enabled")
	}
	u.login()
	u.holds(doc, sample)
	u.enroll()
	u.loginMFA()
}

// abandon sends a request and closes the connection after wait without reading the answer.
func (s *server) abandon(wait time.Duration, path, token, body string) {
	s.t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(s.base, "http://"))
	if err != nil {
		s.t.Fatal(err)
	}
	defer conn.Close()
	_, err = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		path, token, len(body), body)
	if err != nil {
		s.t.Fatal(err)
	}
	time.Sleep(wait)
}

// T13. Unit: app TestActivationFailures, sqlite TestFactorLifecycleAndRotation, crypto
// TestMFASealerRotationAndBinding.
func TestT13_LostAnswerMissingKeyAndStorageFailure(t *testing.T) {
	t.Parallel()
	s := start(t, mfaKey(1), enrollmentOn)

	// The client leaves before the answer: either nothing happened or the factor works.
	for i, wait := range []time.Duration{0, 0, time.Millisecond, 3 * time.Millisecond, 300 * time.Millisecond} {
		u := s.register(fmt.Sprintf("perdida-%d", i))
		doc := u.upload("a.txt", sample)
		e := u.beginEnrollment(obj{"password": u.pass})
		s.abandon(wait, "/v1/auth/mfa/enroll/confirm", u.token, fmt.Sprintf(`{"enrollment_id":%q,"code":%q}`, e.id, e.app.code(t)))
		time.Sleep(100 * time.Millisecond)
		r := u.tryLogin().want(200)
		t.Logf("answer abandoned after %v: login says %v", wait, r.json["status"])
		if r.json["status"] == "mfa_required" {
			u.app = e.app
			u.token = s.verify(r.str("challenge_token"), u.app.code(t)).want(200).str("access_token")
			mustEqual[any](t, "recovery codes after a lost activation", u.mfa()["recovery_codes_remaining"], 10.0)
			u.recoveryCodes = codesOf(u.do("POST", "/v1/me/mfa/recovery-codes/regenerate", obj{"password": u.pass, "code": u.app.code(t)}).want(201))
			s.verify(u.challenge("mfa_required"), u.recoveryCodes[0]).want(200)
		} else {
			if wait >= 300*time.Millisecond {
				t.Error("the activation had time to finish and did not")
			}
			u.token = r.str("access_token")
			u.enroll()
		}
		u.holds(doc, sample)
	}

	// Storage refuses the factor: no session, no factor, and the same configuration still works.
	u := s.register("disco")
	doc := u.upload("a.txt", sample)
	settle()
	e := u.beginEnrollment(obj{"password": u.pass})
	code := e.app.code(t)
	s.exec(`CREATE TRIGGER e2e_fail BEFORE INSERT ON mfa_recovery_codes BEGIN SELECT RAISE(ABORT, 'injected failure'); END`)
	if r := u.tryConfirm(e, code).problem(500, "internal"); strings.Contains(string(r.body), "injected") {
		t.Errorf("the answer shows the internal error: %s", r.body)
	}
	mustEqual(t, "factors after a failed activation", s.count(`SELECT count(*) FROM mfa_factors WHERE user_id = ?`, u.id), 0)
	u.holds(doc, sample)
	s.exec(`DROP TRIGGER e2e_fail`)
	u.activated(e, u.tryConfirm(e, code))

	// A code that cannot be recorded as used gives no session.
	settle()
	challenge := u.challenge("mfa_required")
	code = u.app.code(t)
	s.exec(`CREATE TRIGGER e2e_fail BEFORE UPDATE ON mfa_factors BEGIN SELECT RAISE(ABORT, 'injected failure'); END`)
	s.verify(challenge, code).problem(500, "internal")
	s.exec(`DROP TRIGGER e2e_fail`)
	s.verify(challenge, code).want(200)

	// Without the server key, or with another one, a protected account stays closed.
	free := s.register("livre")
	for _, env := range [][]string{{"FILEBOX_MFA_KEYS=", enrollmentOff}, {mfaKey(9), enrollmentOn}, {mfaKey(9), enrollmentOff}} {
		s.restart(env...)
		u.tryLogin().problem(503, "mfa_unavailable")
		s.do("POST", "/v1/auth/login", "", obj{"nickname": u.nick, "password": "wrong password"}).problem(401, "invalid_credentials")
		free.login()
	}
	s.refuses("FILEBOX_MFA_KEYS=", enrollmentOn)
	s.restart(mfaKey(1), enrollmentOn)
	u.loginMFA()
	u.holds(doc, sample)
}

// T14, the part of the API: what a client from before the second factor sends and reads. The
// new frontend against the previous API belongs to the frontend tests.
func TestT14_OldClient(t *testing.T) {
	t.Parallel()
	s := start(t) // no variable of the second factor, as on the first deployment
	u := s.register("antiga")
	mustEqual(t, "register", u.signupStatus, "registered")
	doc := u.upload("a.txt", sample)
	login := u.tryLogin().want(200)
	mustEqual(t, "token_type", login.str("token_type"), "Bearer")
	login.str("access_token")
	login.str("expires_at")
	for _, k := range []string{"id", "nickname", "role", "created_at", "usage", "max_documents"} {
		if _, ok := u.me().json[k]; !ok {
			t.Errorf("/v1/me lost %q", k)
		}
	}
	if m := u.mfa(); m["available"] != false || m["reminder_due"] != false {
		t.Errorf("offered without configuration: %v", m)
	}
	u.do("POST", "/v1/auth/mfa/enroll/start", obj{"password": u.pass}).problem(503, "enrollment_unavailable")
	u.do("POST", "/v1/me/password", obj{"current_password": u.pass, "new_password": "changed password"}).want(204)
	u.pass = "changed password"
	u.do("POST", "/v1/me/recovery-key", obj{"password": u.pass}).want(201).keys("recovery_key")

	s.restart(mfaKey(1), enrollmentOn, remindersOn)
	u.login()
	u.holds(doc, sample)
	u.enroll()
	// There is nothing in these answers that an old client could take for a session.
	s.ended(u.challenge("mfa_required"))
	s.restart(newMustOn)
	r := s.do("POST", "/v1/auth/register", "", obj{"nickname": "nova", "password": "new password"}).want(201).
		keys("id", "nickname", "role", "created_at", "recovery_key", "status", "challenge_token", "expires_in")
	s.ended(r.str("challenge_token"))
}

// T15. Every test also searches the log of its server for passwords, tokens, keys, codes and file
// names (checkLog). Not provable here: going back to the previous release, which A6 rehearses.
func TestT15_LeaksRestoreAndRollback(t *testing.T) {
	t.Parallel()
	s := start(t, mfaKey(1), enrollmentOn)
	u, free := s.register("ana"), s.register("livre")
	doc := u.upload("segredo do nome.txt", sample)
	u.enroll()
	s.restart(newMustOn)
	pending := s.register("pendente")
	e := pending.beginEnrollment(obj{"challenge_token": pending.signupToken})
	u.loginMFA()
	s.verify(u.challenge("mfa_required"), "ABCD-EFGH-IJKL-MNOP").problem(422, "invalid_code")
	s.stop()

	// The files hold neither the secrets nor what would open the account.
	raw, err := base32.StdEncoding.DecodeString(u.app.secret)
	if err != nil {
		t.Fatal(err)
	}
	private := map[string][]byte{
		"TOTP secret": raw, "TOTP secret in base32": []byte(u.app.secret), "pending TOTP secret": []byte(e.app.secret),
		"password": []byte(u.pass), "recovery key": []byte(u.key), "joined recovery key": []byte(strings.ReplaceAll(u.key, "-", "")),
		"recovery code": []byte(u.recoveryCodes[3]), "joined recovery code": []byte(strings.ReplaceAll(u.recoveryCodes[3], "-", "")),
		"file name": []byte("segredo do nome"), "session token": []byte(u.token), "server key": bytes.Repeat([]byte{1}, 32), "content": sample[:40],
	}
	err = filepath.WalkDir(s.dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		for what, v := range private {
			if bytes.Contains(b, v) {
				t.Errorf("%s has the %s in clear", filepath.Base(path), what)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	// Restore a copy: closed without the key, complete with it.
	backup := filepath.Join(t.TempDir(), "restored")
	if err := os.CopyFS(backup, os.DirFS(s.dir)); err != nil {
		t.Fatal(err)
	}
	restored := startAt(t, backup)
	copied := &user{s: restored, nick: u.nick, pass: u.pass, app: u.app}
	copied.tryLogin().problem(503, "mfa_unavailable")
	restored.restart(mfaKey(1))
	copied.loginMFA()
	copied.holds(doc, sample)
	(&user{s: restored, nick: pending.nick, pass: pending.pass}).tryLogin().problem(503, "enrollment_unavailable")

	// Roll the policies back with active and pending accounts, then forward again.
	s.restart(enrollmentOff, newMustOff)
	u.challenge("mfa_required")
	pending.tryLogin().problem(503, "enrollment_unavailable")
	free.login()
	mustEqual[any](t, "enrollment offered while closed", free.mfa()["available"], false)
	s.restart(enrollmentOn)
	pending.confirm(pending.beginEnrollment(obj{"challenge_token": pending.challenge("enrollment_required")}))

	// Rotate the key: the old one can go after one start with both.
	next := strings.Replace(mfaKey(2), "=1:", "=2:", 1)
	s.restart(mfaKey(1) + "," + strings.TrimPrefix(next, "FILEBOX_MFA_KEYS="))
	s.restart(next)
	u.token = s.verify(u.challenge("mfa_required"), u.recoveryCodes[4]).want(200).str("access_token")
	u.holds(doc, sample)
}
