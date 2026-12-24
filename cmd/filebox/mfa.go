package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/crypto"
	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

// mfaConfig is the second factor policy and the server keys that protect the secrets.
type mfaConfig struct {
	enrollment, reminders, requireAdmin, requireNewAccounts bool
	keys                                                    map[int][]byte
}

// envSwitch reads an on/off variable; unset is off.
func envSwitch(name string) (bool, error) {
	switch v := os.Getenv(name); v {
	case "on":
		return true, nil
	case "", "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s: want on or off, got %q", name, v)
	}
}

// mfaConfigFromEnv reads the FILEBOX_MFA_* settings. A policy without a key is an error: it
// would demand or offer something the server cannot do.
func mfaConfigFromEnv() (mfaConfig, error) {
	var c mfaConfig
	for _, v := range []struct {
		name string
		dst  *bool
	}{
		{"FILEBOX_MFA_ENROLLMENT", &c.enrollment},
		{"FILEBOX_MFA_REMINDERS", &c.reminders},
		{"FILEBOX_MFA_REQUIRE_ADMIN", &c.requireAdmin},
		{"FILEBOX_MFA_REQUIRE_NEW_ACCOUNTS", &c.requireNewAccounts},
	} {
		on, err := envSwitch(v.name)
		if err != nil {
			return mfaConfig{}, err
		}
		*v.dst = on
	}

	source, text := "FILEBOX_MFA_KEYS", os.Getenv("FILEBOX_MFA_KEYS")
	if path := os.Getenv("FILEBOX_MFA_KEYS_FILE"); path != "" {
		if text != "" {
			return mfaConfig{}, errors.New("set only one of FILEBOX_MFA_KEYS and FILEBOX_MFA_KEYS_FILE")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return mfaConfig{}, fmt.Errorf("FILEBOX_MFA_KEYS_FILE: %w", err)
		}
		source, text = "FILEBOX_MFA_KEYS_FILE", string(b)
	}
	if text != "" {
		keys, err := crypto.ParseMFAKeys(text)
		if err != nil {
			return mfaConfig{}, fmt.Errorf("%s: %w", source, err)
		}
		c.keys = keys
	}
	if len(c.keys) == 0 && (c.enrollment || c.reminders || c.requireAdmin || c.requireNewAccounts) {
		return mfaConfig{}, errors.New("a FILEBOX_MFA_* policy is on but neither FILEBOX_MFA_KEYS nor FILEBOX_MFA_KEYS_FILE has a key")
	}
	return c, nil
}

// applyMFAPolicy validates the requirements against the stored state and starts the cutoff for
// new accounts, reporting whether it did. A requirement cannot start while enrollment is off,
// because nobody could comply; once in force, enrollment may be paused.
func applyMFAPolicy(ctx context.Context, c mfaConfig, factors app.MFARepository, users app.UserRepository, now time.Time) (started bool, err error) {
	if c.requireAdmin && !c.enrollment {
		ok, err := adminHasFactor(ctx, factors, users)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, errors.New("FILEBOX_MFA_REQUIRE_ADMIN=on needs FILEBOX_MFA_ENROLLMENT=on until an administrator has a second factor")
		}
	}
	if !c.requireNewAccounts {
		return false, nil
	}
	if !c.enrollment {
		_, inForce, err := factors.SignupCutoff(ctx)
		if err != nil {
			return false, fmt.Errorf("read signup cutoff: %w", err)
		}
		if !inForce {
			return false, errors.New("FILEBOX_MFA_REQUIRE_NEW_ACCOUNTS=on needs FILEBOX_MFA_ENROLLMENT=on the first time")
		}
		return false, nil
	}
	if started, err = factors.StartSignupCutoff(ctx, now); err != nil {
		return false, fmt.Errorf("start signup cutoff: %w", err)
	}
	return started, nil
}

// adminHasFactor reports whether an active administrator has a confirmed factor.
func adminHasFactor(ctx context.Context, factors app.MFARepository, users app.UserRepository) (bool, error) {
	list, err := users.List(ctx)
	if err != nil {
		return false, fmt.Errorf("list users: %w", err)
	}
	for _, u := range list {
		if u.Role != domain.RoleAdmin || u.Status.OrActive() != domain.UserActive {
			continue
		}
		_, err := factors.Factor(ctx, u.ID)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, domain.ErrNotFound) {
			return false, fmt.Errorf("read second factor: %w", err)
		}
	}
	return false, nil
}
