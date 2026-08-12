// Package wire is a standalone re-implementation of the request/response
// crypto used between the xn_nanyou Flutter/PWA client and the Go backend.
//
// Source of truth this mirrors:
//   - package/security/crypt.go                        (backend primitives)
//   - middleware/app_security.go                       (backend envelope)
//   - frontend/mobile/lib/core/stong/stong_crypto.dart (client)
//   - frontend/mobile/lib/http/core/crypto_util.dart   (client)
//
// This package deliberately contains no key material. Profiles are loaded at
// runtime from the project checkout (see profiles.go) or typed into the UI.
package wire

// KeySet is one AES-128-CBC wire profile: a 16-byte utf8 key, a 16-byte utf8
// IV, and the sign secret (which is always the key itself in this project).
type KeySet struct {
	Version string `json:"version"`
	Key     string `json:"key"`
	IV      string `json:"iv"`
	Sign    string `json:"sign"`
}

// Valid reports whether the key and IV are usable as AES-128 material.
func (k KeySet) Valid() bool {
	return len(k.Key) == 16 && len(k.IV) == 16
}

// Preset is a named KeySet surfaced in the UI.
type Preset struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Group  string `json:"group"`
	Note   string `json:"note"`
	Source string `json:"source"`
	KeySet KeySet `json:"keySet"`
}
