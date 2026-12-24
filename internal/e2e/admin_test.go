package e2e

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	noEnvAdmin    = "FILEBOX_ADMIN_NICKNAME="
	noEnvPassword = "FILEBOX_ADMIN_PASSWORD="
)

// adminUserFields are all that an administrator sees of an account.
var adminUserFields = []string{"id", "nickname", "role", "created_at", "documents", "stored_bytes", "max_documents",
	"status", "mfa_enabled", "managed_by_environment", "pending_files"}

func userPath(u *user) string { return "/v1/admin/users/" + u.id }

func (admin *user) see(target *user) response {
	admin.s.t.Helper()
	return admin.do("GET", userPath(target), nil).want(200).keys(adminUserFields...)
}

func (admin *user) deactivate(target *user) response {
	admin.s.t.Helper()
	return admin.do("POST", userPath(target)+"/deactivate", nil)
}

func (admin *user) activate(target *user) response {
	admin.s.t.Helper()
	return admin.do("POST", userPath(target)+"/activate", nil)
}

func (admin *user) remove(target *user) response {
	admin.s.t.Helper()
	return admin.do("POST", userPath(target)+"/deletion", obj{"confirm_nickname": target.nick})
}

func (admin *user) documentsOf(target *user) []obj {
	admin.s.t.Helper()
	return admin.do("GET", userPath(target)+"/documents", nil).want(200).items()
}

// gone waits for the deletion of target to finish.
func (admin *user) gone(target *user) {
	admin.s.t.Helper()
	eventually(admin.s.t, 20*time.Second, "404 for "+target.nick, func() bool {
		return admin.do("GET", userPath(target), nil).status == 404
	})
}

// twoAdmins returns two administrators, none of them in the server configuration.
func twoAdmins(t *testing.T, env ...string) (s *server, a, b *user) {
	t.Helper()
	s = start(t, append(env, "FILEBOX_ADMIN_NICKNAME=ada")...)
	b = s.register("bruno")
	s.restart("FILEBOX_ADMIN_NICKNAME=bruno")
	s.restart(noEnvAdmin, noEnvPassword)
	a = &user{s: s, nick: "ada", pass: adminPass}
	a.login()
	a.id = a.me().str("id")
	b.login()
	return s, a, b
}

// ADM01. Not provable here: an authentication older than five minutes. Unit: app TestAuthorizeAdmin.
func TestADM01_Access(t *testing.T) {
	t.Parallel()
	s, a, b := twoAdmins(t, mfaKey(1), enrollmentOn)
	common, target := s.register("comum"), s.register("alvo")
	doc := target.upload("alvo.txt", sample)
	invite := a.do("POST", "/v1/admin/invites", nil).want(201).str("id")

	b.enroll()
	incomplete := b.challenge("mfa_required")
	a.login()
	revoked := a.token
	a.do("POST", "/v1/auth/logout", nil).want(204)
	b.loginMFA()
	inactive := b.token
	a.login()
	a.deactivate(b).want(200)

	_, routes := contractRoutes(t)
	for _, r := range routes {
		id := target.id
		if strings.HasPrefix(r.path, "/v1/admin/invites") {
			id = invite
		}
		var body any
		switch {
		case r.method == "PATCH":
			body = obj{"max_documents": 0}
		case strings.HasSuffix(r.path, "/deletion"):
			body = obj{"confirm_nickname": target.nick}
		}
		path := r.fill(id, doc)
		s.do(r.method, path, common.token, body).problem(403, "forbidden")
		for name, token := range map[string]string{"none": "", "challenge": incomplete, "revoked": revoked, "inactive": inactive} {
			if got := s.do(r.method, path, token, body); !got.isProblem(401, "unauthorized") {
				t.Errorf("%s %s with session %s: %d %s", r.method, path, name, got.status, got.body)
			}
		}
	}
	after := a.see(target)
	if after.json["status"] != "active" || after.json["max_documents"] != nil || after.json["documents"] != 1.0 {
		t.Errorf("a refused operation had an effect: %s", after.body)
	}
	target.holds(doc, sample)
	if list := a.do("GET", "/v1/admin/invites", nil).want(200).items(); len(list) != 1 || list[0]["revoked_at"] != nil {
		t.Errorf("invites: %v", list)
	}

	// An administrator without the factor the policy demands gets no session at all.
	s.restart(adminMustOn)
	s.do("GET", "/v1/admin/users", a.challenge("enrollment_required"), nil).problem(401, "unauthorized")
}

// slowJobs queues conversions that keep the only worker busy for a while.
func (u *user) slowJobs(n int) []string {
	u.s.t.Helper()
	big := u.upload("grande.csv", []byte(strings.Repeat(strings.Repeat("x", 38)+","+strings.Repeat("y", 40)+"\n", 2<<20/80)))
	var jobs []string
	for range n {
		jobs = append(jobs, u.tryConvert(big, "xlsx", nil).want(202).str("id"))
	}
	return jobs
}

// ADM02. Unit: sqlite TestInactiveOwnerCannotPublish, app TestSheetRecheckedAndInactivePublication.
func TestADM02_Deactivate(t *testing.T) {
	t.Parallel()
	s := start(t, mfaKey(1), enrollmentOn)
	admin, u := s.admin(), s.register("ana")
	doc := u.upload("a.txt", sample)
	u.enroll()
	challenge, ticket := u.challenge("mfa_required"), u.ticket(doc)
	upload := "/v1/uploads/" + u.do("POST", "/v1/uploads", obj{"name": "parcial.bin"}).want(201).str("id")
	u.do("PUT", upload+"/chunks/0", sample).want(200)
	jobs := u.slowJobs(5)
	session := u.token

	r := admin.deactivate(u).want(200)
	mustEqual[any](t, "status", r.json["status"], "inactive")
	mustEqual[any](t, "mfa_enabled", r.json["mfa_enabled"], true)
	published := len(admin.documentsOf(u))
	s.ended(session)
	s.do("GET", ticket, "", nil).problem(404, "not_found")
	s.do("PUT", upload+"/chunks/1", session, sample).problem(401, "unauthorized")
	s.do("POST", upload+"/complete", session, nil).problem(401, "unauthorized")
	s.verify(challenge, u.app.code(t)).problem(410, "challenge_expired")
	u.tryLogin().problem(403, "account_inactive")
	s.do("POST", "/v1/auth/login", "", obj{"nickname": u.nick, "password": "wrong password"}).problem(401, "invalid_credentials")
	mustEqual[any](t, "status after repeating", admin.deactivate(u).want(200).json["status"], "inactive")

	// A password recovery and a restart do not reactivate the account.
	u.pass = "recovered password"
	s.do("POST", "/v1/auth/recover", "", obj{"nickname": u.nick, "recovery_key": u.key, "new_password": u.pass}).want(200)
	u.tryLogin().problem(403, "account_inactive")
	eventually(t, 30*time.Second, "the end of the conversions", func() bool {
		return s.count(`SELECT count(*) FROM conversions WHERE status IN ('queued', 'running')`) == 0
	})
	mustEqual(t, "documents published while inactive", len(admin.documentsOf(u)), published)
	s.restart()
	admin.login()
	mustEqual[any](t, "status after a restart", admin.see(u).json["status"], "inactive")

	mustEqual[any](t, "status after activating", admin.activate(u).want(200).json["status"], "active")
	admin.activate(u).want(200)
	s.ended(session)
	u.loginMFA()
	u.holds(doc, sample)
	mustEqual[any](t, "recovery codes", u.mfa()["recovery_codes_remaining"], 10.0)
	mustEqual(t, "documents after reactivation", len(u.documents()), published)
	u.do("GET", upload, nil).problem(404, "not_found")
	failed := 0
	for _, id := range jobs {
		if r := u.finish(id); r.json["status"] == "failed" {
			failed++
			mustEqual[any](t, "error of an interrupted job", r.json["error_code"], "authorization_expired")
		} else {
			u.do("GET", "/v1/documents/"+r.str("output_document_id"), nil).want(200)
		}
	}
	if failed == 0 {
		t.Error("every conversion ended before the deactivation: nothing was tested")
	}
	s.tidy(s.count(`SELECT count(DISTINCT blob_id) FROM documents`))
}

// ADM03.
func TestADM03_DeleteDocument(t *testing.T) {
	t.Parallel()
	s := start(t)
	admin, u, other := s.admin(), s.register("ana"), s.register("bia")
	first, second := u.upload("original.txt", sample), u.upload("cópia.txt", sample)
	alone := u.upload("sozinho.txt", []byte("sozinho"))
	foreign := other.upload("de outra conta.txt", sample)
	s.tidy(3)

	list := admin.documentsOf(u)
	shared := map[string]any{}
	for _, d := range list {
		if len(d) != 6 || d["owner_id"] != u.id || d["size"] == nil || d["stored_size"] == nil || d["created_at"] == nil {
			t.Errorf("administrative document: %v", d)
		}
		shared[d["id"].(string)] = d["shared"]
	}
	if len(list) != 3 || shared[first] != true || shared[second] != true || shared[alone] != false {
		t.Errorf("shared: %v", shared)
	}

	// The reference of another owner is refused without effects.
	admin.do("DELETE", userPath(u)+"/documents/"+foreign, nil).problem(404, "not_found")
	admin.do("DELETE", userPath(other)+"/documents/"+first, nil).problem(404, "not_found")
	other.holds(foreign, sample)

	ticket, copyTicket := u.ticket(first), u.ticket(second)
	admin.do("DELETE", userPath(u)+"/documents/"+first, nil).want(204)
	s.do("GET", ticket, "", nil).problem(404, "not_found")
	u.do("GET", "/v1/documents/"+first+"/content", nil).problem(404, "not_found")
	u.holds(second, sample)
	mustEqual(t, "copy by ticket", string(s.do("GET", copyTicket, "", nil).want(200).body), string(sample))
	usage := u.me().json["usage"]
	admin.do("DELETE", userPath(u)+"/documents/"+first, nil).problem(404, "not_found")
	after := u.me().json["usage"].(obj)
	if after["documents"] != 2.0 || after["stored_bytes"] != usage.(obj)["stored_bytes"] || admin.see(u).json["documents"] != 2.0 {
		t.Errorf("usage after repeating: %v, was %v", after, usage)
	}
	mustEqual[any](t, "shared without its twin", admin.documentsOf(u)[1]["shared"], false)
	s.tidy(3)

	admin.do("DELETE", userPath(u)+"/documents/"+second, nil).want(204)
	s.tidy(2)
	other.holds(foreign, sample)

	// Only one of two simultaneous requests deletes it.
	rs := s.together(4, func(int) (response, error) {
		return s.send("DELETE", userPath(u)+"/documents/"+alone, admin.token, nil)
	})
	if n := statuses(rs); n[204] != 1 || n[404] != 3 {
		t.Errorf("simultaneous deletions: %v", n)
	}
	s.tidy(1)
	mustEqual[any](t, "stored_bytes of an empty account", u.me().json["usage"].(obj)["stored_bytes"], 0.0)
}

// ADM04. The disk failure is a directory in the place of a stored file: nothing can remove it as
// a file. Unit: sqlite TestADM04ResumeDeletion and TestAuditFailureRollsBack.
func TestADM04_DeleteAccountAndResume(t *testing.T) {
	t.Parallel()
	s := start(t, mfaKey(1), enrollmentOn)
	admin, u, other := s.admin(), s.register("ana"), s.register("bia")
	stuck, twin := u.upload("a.txt", sample), u.upload("b.txt", sample)
	for _, text := range []string{"um", "dois", "três"} {
		u.upload(text+".txt", []byte(text))
	}
	kept := other.upload("a.txt", sample)
	other.enroll()
	u.enroll()
	challenge, ticket, session := u.challenge("mfa_required"), u.ticket(twin), u.token
	upload := "/v1/uploads/" + u.do("POST", "/v1/uploads", obj{"name": "parcial.bin"}).want(201).str("id")
	u.do("PUT", upload+"/chunks/0", sample).want(200)
	u.slowJobs(5)

	blob := filepath.Join(s.dir, "store", "blobs", stuck[:2], stuck[2:4], stuck+".fbx")
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(blob, "in the way"), 0o755); err != nil {
		t.Fatal(err)
	}

	r := admin.remove(u).want(202)
	mustEqual[any](t, "status", r.json["status"], "deleting")
	s.ended(session)
	s.do("GET", ticket, "", nil).problem(404, "not_found")
	s.do("PUT", upload+"/chunks/1", session, sample).problem(401, "unauthorized")
	s.verify(challenge, u.recoveryCodes[0]).problem(410, "challenge_expired")
	u.tryLogin().problem(401, "invalid_credentials")
	s.do("POST", "/v1/auth/recover", "", obj{"nickname": u.nick, "recovery_key": u.key, "new_password": "other password"}).
		problem(401, "invalid_credentials")
	admin.activate(u).problem(409, "account_deleting")

	// Everything but the stuck file goes; the account is not reported as deleted.
	pending := func() bool {
		r := admin.see(u)
		return r.json["status"] == "deleting" && r.json["pending_files"] == 1.0 && len(s.files("blobs")) == 1
	}
	eventually(t, 20*time.Second, "one pending file for a second, with the last conversion ended", func() bool {
		for range 20 {
			if !pending() {
				return false
			}
			time.Sleep(50 * time.Millisecond)
		}
		return true
	})
	mustEqual(t, "keys and factors left", s.count(`SELECT (SELECT count(*) FROM mfa_factors WHERE user_id = ?1) +
		(SELECT count(*) FROM documents WHERE owner_id = ?1) + (SELECT count(*) FROM conversions WHERE owner_id = ?1) +
		(SELECT count(*) FROM users WHERE id = ?1 AND (length(wrapped_key) > 0 OR recovery_wrapped_key IS NOT NULL OR password_hash <> ''))`, u.id), 0)
	s.restart()
	admin.login()
	time.Sleep(500 * time.Millisecond) // the clean-up of the start
	if !pending() {
		t.Fatalf("after a restart: %s, blobs %v", admin.see(u).body, s.files("blobs"))
	}
	admin.do("POST", userPath(u)+"/deletion", obj{"confirm_nickname": "outra"}).problem(400, "confirmation_mismatch")
	mustEqual[any](t, "status after repeating", admin.remove(u).want(202).json["status"], "deleting")
	s.do("POST", "/v1/auth/register", "", obj{"nickname": u.nick, "password": "password x"}).problem(409, "nickname_taken")

	if err := os.Remove(filepath.Join(blob, "in the way")); err != nil {
		t.Fatal(err)
	}
	// Retry now instead of in a minute, unless the attempt of the previous request just finished it.
	if r := admin.remove(u); r.status != 404 {
		r.want(202)
	}
	admin.gone(u)
	admin.remove(u).problem(404, "not_found")
	other.loginMFA()
	other.holds(kept, sample)
	s.tidy(1)
	again := s.register("ana") // a new account has nothing of the old one
	mustEqual(t, "documents of the new account", len(again.documents()), 0)
	mustEqual(t, "audited end of the deletion", s.count(`SELECT count(*) FROM admin_audit WHERE action = 'user.deleted' AND target_user_id = ?`, u.id), 1)

	// Killed right after the answer: the next start finishes on its own.
	for _, text := range []string{"1", "2", "3"} {
		again.upload(text+".txt", []byte(text))
	}
	admin.remove(again).want(202)
	s.restart()
	admin.login()
	admin.gone(again)
	s.tidy(1)

	// Killed right after the worker published the output of a conversion of the deleted account:
	// the worker had no time to take the file back. Its last step before that, the rename, is
	// done here on the file it was writing.
	largest := limitWorkbook(t)    // the slowest conversion there is
	pause := 50 * time.Millisecond // for the clean-up to look at the queue; halved on fast machines
	for try := 0; ; try++ {
		if try == 15 {
			t.Fatal("every conversion ended before the server was killed")
		}
		v := s.register(fmt.Sprintf("vitima-%d", try))
		job := v.tryConvert(v.upload("grande.xlsx", largest), "csv", nil).want(202).str("id")
		part := filepath.Join(s.dir, "store", "tmp", job+".part")
		writing := func() bool { _, err := os.Stat(part); return err == nil }
		eventually(t, 10*time.Second, "the output of the conversion", writing)
		admin.remove(v).want(202)
		time.Sleep(pause)
		pause /= 2
		s.stop()
		published := writing()
		if published {
			final := filepath.Join(s.dir, "store", "blobs", job[:2], job[2:4], job+".fbx")
			if err := os.MkdirAll(filepath.Dir(final), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(part, final); err != nil {
				t.Fatal(err)
			}
		}
		s.restart()
		admin.login()
		admin.gone(v)
		s.tidy(1)
		if published {
			break
		}
	}
	other.loginMFA()
	other.holds(kept, sample)
}

// ADM05. Unit: sqlite TestADM05ConcurrentLastAdmin.
func TestADM05_LastAdministrator(t *testing.T) {
	t.Parallel()
	s, a, b := twoAdmins(t)
	active := func() int {
		return s.count(`SELECT count(*) FROM users WHERE role = 'admin' AND status = 'active'`)
	}
	for _, action := range []func(*user, *user) response{(*user).deactivate, (*user).remove} {
		action(a, a).problem(409, "self_operation")
	}
	// Each one tries to deactivate the other at the same time.
	for range 5 {
		admins := []*user{a, b}
		rs := s.together(6, func(i int) (response, error) {
			return s.send("POST", userPath(admins[1-i%2])+"/deactivate", admins[i%2].token, nil)
		})
		for _, r := range rs {
			if r.status != 200 && !r.isProblem(401, "unauthorized") && !r.isProblem(409, "last_admin") {
				t.Errorf("simultaneous deactivation: %d %s", r.status, r.body)
			}
		}
		mustEqual(t, "active administrators", active(), 1)
		winner, loser := a, b
		if a.do("GET", "/v1/me", nil).status != 200 {
			winner, loser = b, a
		}
		winner.activate(loser).want(200)
		loser.login()
	}

	// An invite of an inactive or deleted administrator cannot be used.
	s.restart(inviteOnly)
	a.login()
	b.login()
	invite := obj{"nickname": "convidada", "password": "password x", "invite_code": b.do("POST", "/v1/admin/invites", nil).want(201).str("code")}
	a.deactivate(b).want(200)
	s.do("POST", "/v1/auth/register", "", invite).problem(400, "invalid_invite")

	// The configuration neither reactivates nor allows deactivating its administrator.
	s.restart("FILEBOX_ADMIN_NICKNAME="+b.nick, "FILEBOX_ADMIN_PASSWORD="+adminPass)
	b.tryLogin().problem(403, "account_inactive")
	a.login()
	mustEqual[any](t, "managed_by_environment", a.see(b).json["managed_by_environment"], true)
	a.activate(b).want(200)
	b.login()
	a.deactivate(b).problem(409, "admin_managed_by_environment")
	a.remove(b).problem(409, "admin_managed_by_environment")
	b.me()
	mustEqual[any](t, "managed_by_environment", b.see(a).json["managed_by_environment"], false)

	s.restart(noEnvAdmin, noEnvPassword)
	a.login()
	a.remove(b).want(202)
	a.gone(b)
	s.do("POST", "/v1/auth/register", "", invite).problem(400, "invalid_invite")
	mustEqual(t, "active administrators", active(), 1)

	// Simultaneous deletion and deactivation of the last two.
	s.restart("FILEBOX_ADMIN_NICKNAME=carla", "FILEBOX_ADMIN_PASSWORD="+adminPass)
	s.restart(noEnvAdmin, noEnvPassword)
	a.login()
	c := &user{s: s, nick: "carla", pass: adminPass}
	c.login()
	c.id = c.me().str("id")
	s.together(2, func(i int) (response, error) {
		if i == 0 {
			return s.send("POST", userPath(c)+"/deletion", a.token, obj{"confirm_nickname": c.nick})
		}
		return s.send("POST", userPath(a)+"/deactivate", c.token, nil)
	})
	mustEqual(t, "active administrators", active(), 1)
}

// ADM06. The focus and the disabled button of a double click belong to the frontend tests.
func TestADM06_ConfirmationRepetitionAndPrivacy(t *testing.T) {
	t.Parallel()
	s := start(t, mfaKey(1), enrollmentOn)
	admin, u := s.admin(), s.register("Ana.Souza")
	name := "laudo médico sigiloso.txt"
	doc := u.upload(name, sample)
	extra := u.upload("extra.txt", []byte("extra"))
	u.enroll()
	ids := map[string]bool{}
	var bodies bytes.Buffer
	call := func(method, path string, body any) response {
		t.Helper()
		r := admin.do(method, path, body, "X-Request-ID", "chosen-by-the-client")
		bodies.Write(r.body)
		id := r.header.Get("X-Request-ID")
		if id == "" || id == "chosen-by-the-client" || ids[id] {
			t.Errorf("%s %s: X-Request-ID %q", method, path, id)
		}
		ids[id] = true
		return r
	}

	// Looking and giving up change nothing.
	before := string(admin.see(u).body)
	call("GET", userPath(u), nil).want(200)
	call("GET", userPath(u)+"/documents", nil).want(200)
	list := call("GET", "/v1/admin/users", nil).want(200)
	for _, item := range list.items() {
		response{t: t, what: list.what, json: item}.keys(adminUserFields...)
	}
	call("PATCH", userPath(u), obj{"max_documents": nil}).want(200).keys(adminUserFields...)
	for _, bad := range []any{obj{"confirm_nickname": "ana.souza"}, obj{"confirm_nickname": "Ana.Souza "}, obj{"confirm_nickname": ""}} {
		r := call("POST", userPath(u)+"/deletion", bad)
		if !r.isProblem(400, "confirmation_mismatch") && !r.isProblem(400, "invalid_request") {
			t.Errorf("confirmation %v: %d %s", bad, r.status, r.body)
		}
	}
	call("POST", userPath(u)+"/deletion", nil).problem(400, "invalid_request")
	call("POST", userPath(u)+"/deletion", obj{"confirm_nickname": u.nick, "force": true}).problem(400, "invalid_request")
	for _, id := range []string{"x", "00000000-0000-4000-8000-000000000000"} {
		call("GET", "/v1/admin/users/"+id, nil).problem(404, "not_found")
		call("GET", "/v1/admin/users/"+id+"/documents", nil).problem(404, "not_found")
		call("POST", "/v1/admin/users/"+id+"/deactivate", nil).problem(404, "not_found")
		call("DELETE", userPath(u)+"/documents/"+id, nil).problem(404, "not_found")
	}
	mustEqual(t, "account after giving up", string(admin.see(u).body), before)
	if s.do("GET", "/v1/admin/users", u.token, nil).header.Get("X-Request-ID") == "" {
		t.Error("a refusal has no X-Request-ID")
	}
	u.holds(doc, sample)

	deleted := call("DELETE", userPath(u)+"/documents/"+extra, nil).want(204).header.Get("X-Request-ID")
	mustEqual(t, "audit of the document", s.count(`SELECT count(*) FROM admin_audit WHERE correlation_id = ? AND action = 'document.delete'
		AND result = 'ok' AND actor_id = ? AND target_user_id = ? AND target_document_id = ?`, deleted, admin.id, u.id, extra), 1)
	mustEqual(t, "audited refusals", s.count(`SELECT count(*) FROM admin_audit WHERE action = 'user.delete' AND result = 'confirmation_mismatch'`) > 0, true)

	// A double click has the effect of one.
	for _, action := range []string{"deactivate", "activate"} {
		for _, r := range s.together(2, func(int) (response, error) { return s.send("POST", userPath(u)+"/"+action, admin.token, nil) }) {
			r.want(200)
		}
	}
	for _, r := range s.together(3, func(int) (response, error) {
		return s.send("POST", userPath(u)+"/deletion", admin.token, obj{"confirm_nickname": u.nick})
	}) {
		if r.status != 202 && r.status != 404 {
			t.Errorf("simultaneous deletion: %d %s", r.status, r.body)
		}
	}
	admin.gone(u)
	s.tidy(0)

	// Nothing private in the answers, the audit or the log (checkLog looks for the secrets).
	private := []string{name, "laudo", "extra.txt", "text/plain", "octet-stream", u.pass, u.key, u.token, u.app.secret, u.recoveryCodes[0], "sha256", "sealed", "wrapped"}
	for _, p := range private {
		if strings.Contains(bodies.String(), p) {
			t.Errorf("an administrative answer has %q", p)
		}
	}
	audit := s.auditText()
	for _, p := range append(private, u.nick, admin.nick, admin.token) {
		if strings.Contains(audit, p) {
			t.Errorf("the audit has %q", p)
		}
	}
	for _, p := range []string{u.nick, "laudo"} {
		if strings.Contains(s.logText(), p) {
			t.Errorf("the log has %q", p)
		}
	}
}

// auditText returns every column of every audit entry.
func (s *server) auditText() string {
	s.t.Helper()
	db := s.db()
	defer db.Close()
	rows, err := db.Query(`SELECT * FROM admin_audit`)
	if err != nil {
		s.t.Fatal(err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		s.t.Fatal(err)
	}
	var out []string
	for rows.Next() {
		values := make([]string, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			s.t.Fatal(err)
		}
		out = append(out, strings.Join(values, " "))
	}
	if err := rows.Err(); err != nil || len(out) == 0 {
		s.t.Fatalf("%d audit entries, %v", len(out), err)
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}
