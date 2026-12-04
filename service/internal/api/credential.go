package api

// The EDR API credential: an auto-generated password for the machine's local
// user, so external tools (SOAR) can log into /api/auth/login and drive the
// API. DPAPI-encrypted at rest; full value only visible in the Integrations
// settings tab on the machine that created it.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const credentialSettingKey = "api-credential"

type apiCredential struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// ensureCredential returns the stored API password, generating one on first
// use. The plaintext is DPAPI-encrypted in the settings table.
func (l *Local) ensureCredential(ctx context.Context) (apiCredential, error) {
	enc, err := l.DB.GetSetting(ctx, credentialSettingKey)
	if err != nil {
		return apiCredential{}, err
	}
	if enc != "" {
		if plain, derr := DecryptKey(enc); derr == nil && plain != "" {
			return apiCredential{Email: l.credEmail, Password: plain}, nil
		}
	}
	// first use: generate a 24-byte random password
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return apiCredential{}, err
	}
	password := hex.EncodeToString(raw)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return apiCredential{}, err
	}
	if err := l.DB.SetUserPasswordHash(ctx, l.credUserID, string(hash)); err != nil {
		return apiCredential{}, err
	}
	enc, err = EncryptKey(password)
	if err != nil {
		return apiCredential{}, err
	}
	if err := l.DB.SetSetting(ctx, credentialSettingKey, enc); err != nil {
		return apiCredential{}, err
	}
	return apiCredential{Email: l.credEmail, Password: password}, nil
}

func (l *Local) credentialGet(w http.ResponseWriter, r *http.Request) {
	cred, err := l.ensureCredential(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"email":    cred.Email,
		"password": cred.Password,
		"note":     "Paste email + password into SOAR's aegis-edr connector credential. Stored DPAPI-encrypted on this device only.",
	})
}

func (l *Local) credentialRotate(w http.ResponseWriter, r *http.Request) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	password := hex.EncodeToString(raw)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := l.DB.SetUserPasswordHash(r.Context(), l.credUserID, string(hash)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	enc, err := EncryptKey(password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := l.DB.SetSetting(r.Context(), credentialSettingKey, enc); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"email":    l.credEmail,
		"password": password,
		"note":     "Previous credential is now invalid. Paste the new one into SOAR.",
	})
}

// credentialEmail derives the login email for the local user.
func credentialEmail(email string) string {
	return strings.TrimSpace(email)
}
