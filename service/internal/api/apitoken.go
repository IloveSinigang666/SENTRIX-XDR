package api

// The settings-managed API token: a machine-integration bearer token (SOAR)
// stored DPAPI-encrypted in the settings table, accepted by the shared
// requireAuth middleware as the dedicated service account. Visible only on
// the device that created it — same trust model as the API credential.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

const apiTokenSettingKey = "api-token"

// InitAPIToken arms the lab server with the stored token, if one exists.
// Called once at service boot, before the pipe starts serving.
func (l *Local) InitAPIToken(ctx context.Context) error {
	if l.SetAPIToken == nil || l.EnsureServiceUser == nil {
		return nil // hooks not wired (older host build)
	}
	enc, err := l.DB.GetSetting(ctx, apiTokenSettingKey)
	if err != nil || enc == "" {
		return err
	}
	plain, err := DecryptKey(enc)
	if err != nil || plain == "" {
		return err
	}
	if err := l.EnsureServiceUser(ctx); err != nil {
		return err
	}
	l.SetAPIToken(plain)
	return nil
}

func (l *Local) tokenGet(w http.ResponseWriter, r *http.Request) {
	if l.SetAPIToken == nil || l.EnsureServiceUser == nil {
		writeErr(w, http.StatusNotImplemented, "token auth unavailable in this build")
		return
	}
	enc, err := l.DB.GetSetting(r.Context(), apiTokenSettingKey)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if enc == "" {
		l.tokenRotate(w, r) // first view provisions the token
		return
	}
	plain, err := DecryptKey(enc)
	if err != nil || plain == "" {
		writeErr(w, http.StatusInternalServerError, "stored token unreadable — rotate it")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token": plain,
		"note":  "Paste this token as the aegis-edr connector credential in SOAR (bare token, no email:password). Stored DPAPI-encrypted on this device only.",
	})
}

func (l *Local) tokenRotate(w http.ResponseWriter, r *http.Request) {
	if l.SetAPIToken == nil || l.EnsureServiceUser == nil {
		writeErr(w, http.StatusNotImplemented, "token auth unavailable in this build")
		return
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	token := hex.EncodeToString(raw)
	if err := l.EnsureServiceUser(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	enc, err := EncryptKey(token)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := l.DB.SetSetting(r.Context(), apiTokenSettingKey, enc); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	l.SetAPIToken(token)
	writeJSON(w, http.StatusOK, map[string]any{
		"token": token,
		"note":  "Previous token is now invalid. Paste the new one into SOAR.",
	})
}
