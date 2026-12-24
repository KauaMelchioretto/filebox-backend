package httpapi

import (
	"fmt"
	"net/http"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

const mfaIssuer = "Filebox" // the one in app.TOTP's URI

// mfaRoutes registers the second factor and re-authentication routes.
func (s *server) mfaRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/auth/mfa/enroll/start", s.startEnrollment)
	mux.HandleFunc("POST /v1/auth/mfa/enroll/confirm", s.confirmEnrollment)
	mux.HandleFunc("POST /v1/auth/mfa/verify", s.verifyMFA)
	mux.HandleFunc("POST /v1/auth/reauthenticate", s.auth(s.reauthenticate))
	mux.HandleFunc("POST /v1/me/mfa/reminder/snooze", s.auth(s.snoozeReminder))
	mux.HandleFunc("POST /v1/me/mfa/recovery-codes/regenerate", s.auth(s.regenerateRecoveryCodes))
	mux.HandleFunc("POST /v1/me/mfa/disable", s.auth(s.disableMFA))
}

// passwordConfirmation is the body of every operation that verifies the identity again.
type passwordConfirmation struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

// missing is the error of a required field that is absent or empty.
func missing(field string) error {
	return fmt.Errorf("%w: %s is required", domain.ErrInvalidInput, field)
}

func seconds(d time.Duration) int { return int(d / time.Second) }

func loginJSON(res app.LoginResult) map[string]any {
	if res.Status != app.LoginAuthenticated {
		return map[string]any{
			"status": res.Status, "challenge_token": res.ChallengeToken, "expires_in": seconds(res.ExpiresIn),
		}
	}
	return map[string]any{
		"status": res.Status, "access_token": res.Token, "token_type": "Bearer", "expires_at": res.ExpiresAt,
	}
}

func mfaStateJSON(st app.MFAState) map[string]any {
	out := map[string]any{
		"available": st.Available, "enabled": st.Enabled, "required": st.Required,
		"can_disable": st.CanDisable, "reminder_due": st.ReminderDue,
		"confirmed_at": optTime(st.ConfirmedAt), "recovery_codes_remaining": nil,
	}
	if st.Enabled {
		out["recovery_codes_remaining"] = st.RecoveryCodesLeft
	}
	return out
}

// startEnrollment takes either a login challenge, ignoring any session, or a session.
func (s *server) startEnrollment(w http.ResponseWriter, r *http.Request) {
	var c struct {
		ChallengeToken string `json:"challenge_token"`
		passwordConfirmation
	}
	if err := decodeJSON(w, r, &c, false); err != nil {
		s.fail(w, err)
		return
	}
	if c.ChallengeToken != "" {
		setup, err := s.Auth.StartRequiredEnrollment(r.Context(), c.ChallengeToken)
		s.writeSetup(w, setup, err)
		return
	}
	s.auth(func(w http.ResponseWriter, r *http.Request, sess domain.Session) {
		if c.Password == "" {
			s.fail(w, missing("password"))
			return
		}
		setup, err := s.Auth.StartEnrollment(r.Context(), sess, bearer(r), c.Password, c.Code)
		s.writeSetup(w, setup, err)
	})(w, r)
}

func (s *server) writeSetup(w http.ResponseWriter, setup app.MFASetup, err error) {
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enrollment_id": setup.ID, "secret": setup.Secret, "otpauth_uri": setup.URI,
		"issuer": mfaIssuer, "account": setup.Account, "expires_in": seconds(setup.ExpiresIn),
	})
}

// confirmEnrollment is authorised like startEnrollment.
func (s *server) confirmEnrollment(w http.ResponseWriter, r *http.Request) {
	var c struct {
		ChallengeToken string `json:"challenge_token"`
		EnrollmentID   string `json:"enrollment_id"`
		Code           string `json:"code"`
	}
	if err := decodeJSON(w, r, &c, false); err != nil {
		s.fail(w, err)
		return
	}
	confirm := func(w http.ResponseWriter, activate func() (app.ActivatedMFA, error)) {
		switch {
		case c.EnrollmentID == "":
			s.fail(w, missing("enrollment_id"))
			return
		case c.Code == "":
			s.fail(w, missing("code"))
			return
		}
		res, err := activate()
		if err != nil {
			s.fail(w, err)
			return
		}
		out := loginJSON(res.LoginResult)
		out["recovery_codes"] = res.RecoveryCodes
		writeJSON(w, http.StatusOK, out)
	}
	if c.ChallengeToken != "" {
		confirm(w, func() (app.ActivatedMFA, error) {
			return s.Auth.ConfirmRequiredEnrollment(r.Context(), c.ChallengeToken, c.EnrollmentID, c.Code)
		})
		return
	}
	s.auth(func(w http.ResponseWriter, r *http.Request, sess domain.Session) {
		confirm(w, func() (app.ActivatedMFA, error) {
			return s.Auth.ConfirmEnrollment(r.Context(), sess, bearer(r), c.EnrollmentID, c.Code)
		})
	})(w, r)
}

func (s *server) verifyMFA(w http.ResponseWriter, r *http.Request) {
	var c struct {
		ChallengeToken string `json:"challenge_token"`
		Code           string `json:"code"`
	}
	if err := decodeJSON(w, r, &c, false); err != nil {
		s.fail(w, err)
		return
	}
	switch {
	case c.ChallengeToken == "":
		s.fail(w, missing("challenge_token"))
		return
	case c.Code == "":
		s.fail(w, missing("code"))
		return
	}
	res, err := s.Auth.VerifyChallenge(r.Context(), c.ChallengeToken, c.Code)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := loginJSON(res.LoginResult)
	out["recovery_code_used"] = res.RecoveryCodeUsed
	if res.RecoveryCodeUsed {
		out["recovery_codes_remaining"] = res.RecoveryCodesLeft
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) reauthenticate(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	var c passwordConfirmation
	if err := decodeJSON(w, r, &c, false); err != nil {
		s.fail(w, err)
		return
	}
	until, err := s.Auth.Reauthenticate(r.Context(), sess, bearer(r), c.Password, c.Code)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid_until": until})
}

func (s *server) snoozeReminder(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	at, err := s.Auth.SnoozeMFAReminder(r.Context(), sess)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"remind_after": at})
}

func (s *server) regenerateRecoveryCodes(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	var c passwordConfirmation
	if err := decodeJSON(w, r, &c, false); err != nil {
		s.fail(w, err)
		return
	}
	codes, err := s.Auth.RegenerateRecoveryCodes(r.Context(), sess, bearer(r), c.Password, c.Code)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"recovery_codes": codes})
}

func (s *server) disableMFA(w http.ResponseWriter, r *http.Request, sess domain.Session) {
	var c passwordConfirmation
	if err := decodeJSON(w, r, &c, false); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Auth.DisableMFA(r.Context(), sess, bearer(r), c.Password, c.Code); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
