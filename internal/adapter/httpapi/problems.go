package httpapi

import (
	"errors"
	"net/http"

	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// accountProblems maps the errors of account state, second factor and administration.
var accountProblems = []struct {
	err    error
	status int
	code   string
}{
	{domain.ErrAccountInactive, http.StatusForbidden, "account_inactive"},
	{domain.ErrAccountDeleting, http.StatusConflict, "account_deleting"},
	{domain.ErrInvalidCode, http.StatusUnprocessableEntity, "invalid_code"},
	{domain.ErrCodeRequired, http.StatusForbidden, "mfa_code_required"},
	{domain.ErrChallengeExpired, http.StatusGone, "challenge_expired"},
	{domain.ErrMFAUnavailable, http.StatusServiceUnavailable, "mfa_unavailable"},
	{domain.ErrEnrollmentClosed, http.StatusServiceUnavailable, "enrollment_unavailable"},
	{domain.ErrMFAAlreadyEnabled, http.StatusConflict, "mfa_already_enabled"},
	{domain.ErrMFANotEnabled, http.StatusConflict, "mfa_not_enabled"},
	{domain.ErrMFARequiredByPolicy, http.StatusForbidden, "mfa_required_by_policy"},
	{domain.ErrMFAEnrollmentRequired, http.StatusForbidden, "mfa_enrollment_required"},
	{domain.ErrReauthRequired, http.StatusForbidden, "reauthentication_required"},
	{domain.ErrSelfOperation, http.StatusConflict, "self_operation"},
	{domain.ErrLastAdmin, http.StatusConflict, "last_admin"},
	{domain.ErrAdminManagedByEnv, http.StatusConflict, "admin_managed_by_environment"},
	{domain.ErrConfirmationMismatch, http.StatusBadRequest, "confirmation_mismatch"},
}

func accountProblem(err error) (status int, code string, ok bool) {
	for _, p := range accountProblems {
		if errors.Is(err, p.err) {
			return p.status, p.code, true
		}
	}
	return 0, "", false
}
