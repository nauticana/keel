package handler

import (
	"net/http"

	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/config"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/user"
)

const codeSecondFactorRequired = "second_factor_required"

func init() {
	RegisterErrorCode(user.ErrTwoFactorCodeUsed, http.StatusUnauthorized, "second_factor_code_used")
	RegisterErrorCode(user.ErrTwoFactorNotSetUp, http.StatusConflict, "second_factor_not_set_up")
	RegisterErrorMessage(user.ErrLegalHold, http.StatusConflict, "", "the account cannot be deleted at this time")
}

// secondFactorPending reports whether the sign-in stops here: an account with
// 2FA on a device that is not trusted gets a login token for the 2FA step in
// place of session tokens, and so does an account without 2FA on a new device
// under stepup_new_device. It has written the response when it returns true.
func (h *AbstractHandler) secondFactorPending(w http.ResponseWriter, r *http.Request, session *model.UserSession) bool {
	if !session.TwoFactorEnabled {
		return h.stepUpPending(w, r, session)
	}
	if secret := DefaultTrustedDeviceCookie.Get(r); secret != "" {
		if trusted, _ := h.UserService.IsTrustedDevice(session.Id, secret); trusted {
			return false
		}
	}
	loginToken, err := h.UserService.CreateLoginToken(session.Id, session.SignInMethod)
	if err != nil {
		h.WriteServiceError(w, r, err)
		return true
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{
		"twoFactorRequired": true,
		"loginToken":        loginToken,
	})
	return true
}

// possessionSecondFactorPending is secondFactorPending for a sign-in that
// already proved possession (one-time code, social): it applies only under
// second_factor_all_methods and only to an account with 2FA.
func (h *AbstractHandler) possessionSecondFactorPending(w http.ResponseWriter, r *http.Request, session *model.UserSession) bool {
	if !config.Config().SecondFactorAllMethods {
		return false
	}
	account, err := h.UserService.GetUserById(session.Id)
	if err != nil {
		h.WriteServiceError(w, r, err)
		return true
	}
	if !account.TwoFactorEnabled {
		return false
	}
	session.TwoFactorEnabled = true
	return h.secondFactorPending(w, r, session)
}

// stepUpPending sends a code to a user without 2FA signing in from a device
// not seen before; the code is verified at the 2FA step.
func (h *AbstractHandler) stepUpPending(w http.ResponseWriter, r *http.Request, session *model.UserSession) bool {
	if !config.Config().StepUpNewDevice {
		return false
	}
	device, _ := sessionDevice(w, r, false)
	known, err := h.UserService.IsKnownDevice(session.Id, device.DeviceSecret)
	if err == nil && known {
		return false
	}
	var loginToken string
	if err == nil {
		loginToken, err = h.UserService.CreateLoginToken(session.Id, session.SignInMethod)
	}
	if err == nil {
		err = h.UserService.SendStepUpCode(session.Id)
	}
	if err != nil {
		h.WriteServiceError(w, r, err)
		return true
	}
	common.WriteJSON(w, http.StatusOK, map[string]any{
		"twoFactorRequired": true,
		"twoFactorMethod":   "email",
		"loginToken":        loginToken,
	})
	return true
}

// secondFactorCode is the code of a 403 the caller can lift by passing a
// second factor: their session has passed none and their token says they hold
// a role that needs one. Empty otherwise.
func (h *AbstractHandler) secondFactorCode(r *http.Request) string {
	if r == nil {
		return ""
	}
	if session := h.ParseSession(r); session != nil && session.SecondFactorRequired && session.TwoFactorVerifiedAt == 0 {
		return codeSecondFactorRequired
	}
	return ""
}
