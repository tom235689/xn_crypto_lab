package wire

import (
	"strings"
	"testing"
)

// testKeys is neutral material invented for the test suite — not a profile
// used by any environment. The golden values below were produced by running
// aksm/package/security (the real backend) against this same key set, so a
// failure here means this port has drifted from the backend.
var testKeys = KeySet{
	Version: "v9",
	Key:     "0123456789abcdef",
	IV:      "fedcba9876543210",
	Sign:    "0123456789abcdef",
}

const (
	goldenPlain        = `{"platform":"web"}`
	goldenCipher       = "557gAZ3ySYRxjgoxM87IRmBMVD84nWyFAaUOXecGjrA="
	goldenTimestamp    = int64(1700000000)
	goldenRequestSign  = "92a83a699b34848649770d9141e69083"
	goldenResponseSign = "0c772b77e5bd5b93fd229bce98ffffea"
)

func TestEncryptCBCMatchesBackend(t *testing.T) {
	got, err := EncryptCBCBase64([]byte(goldenPlain), testKeys)
	if err != nil {
		t.Fatalf("EncryptCBCBase64() error = %v", err)
	}
	if got != goldenCipher {
		t.Fatalf("cipher = %q, want %q", got, goldenCipher)
	}
}

func TestDecryptCBCMatchesBackend(t *testing.T) {
	got, err := DecryptCBCBase64(goldenCipher, testKeys)
	if err != nil {
		t.Fatalf("DecryptCBCBase64() error = %v", err)
	}
	if string(got) != goldenPlain {
		t.Fatalf("plain = %q, want %q", got, goldenPlain)
	}
}

func TestCBCRoundTripCoversBlockBoundaries(t *testing.T) {
	// 15/16/17 bytes exercise short-pad, full-pad-block and spillover.
	for length := 0; length <= 64; length++ {
		plain := strings.Repeat("x", length)
		encrypted, err := EncryptCBCBase64([]byte(plain), testKeys)
		if err != nil {
			t.Fatalf("length %d: encrypt error = %v", length, err)
		}
		decrypted, err := DecryptCBCBase64(encrypted, testKeys)
		if err != nil {
			t.Fatalf("length %d: decrypt error = %v", length, err)
		}
		if string(decrypted) != plain {
			t.Fatalf("length %d: round trip = %q", length, decrypted)
		}
	}
}

// The client posts base64 unescaped inside a form body, so url.ParseQuery
// turns bare '+' into ' '. Rewriting must happen before trimming, or a
// leading/trailing '+' is lost for good.
func TestDecryptRepairsPlusTurnedIntoSpace(t *testing.T) {
	plain, cipher := plaintextWhoseCipherHasPlus(t)
	mangled := strings.ReplaceAll(cipher, "+", " ")

	got, err := DecryptCBCBase64(mangled, testKeys)
	if err != nil {
		t.Fatalf("DecryptCBCBase64(%q) error = %v", mangled, err)
	}
	if string(got) != plain {
		t.Fatalf("plain = %q, want %q", got, plain)
	}
}

func TestNormalizeCipherTextSurvivesTrailingPlus(t *testing.T) {
	// A '+' at the very end becomes a space, and TrimSpace would eat it.
	if got, want := NormalizeCipherText("AAAA "), "AAAA+"; got != want {
		t.Fatalf("normalized = %q, want %q", got, want)
	}
	if got, want := NormalizeCipherText("AAAA\r\n"), "AAAA"; got != want {
		t.Fatalf("normalized = %q, want %q", got, want)
	}
}

func TestDecryptRejectsWrongKey(t *testing.T) {
	wrong := testKeys
	wrong.Key = "fedcba9876543210"
	if _, err := DecryptCBCBase64(goldenCipher, wrong); err == nil {
		t.Fatal("expected a padding error with the wrong key")
	}
}

func TestRequestSignMatchesBackend(t *testing.T) {
	got := MakeLegacySign(map[string]string{
		"_ver":      testKeys.Version,
		"data":      goldenCipher,
		"timestamp": "1700000000",
	}, testKeys.Sign)
	if got != goldenRequestSign {
		t.Fatalf("sign = %s, want %s", got, goldenRequestSign)
	}
}

// A `data` value whose '+' arrived as ' ' must still sign identically —
// that rewrite lives in the signing path as well as the decrypt path.
func TestRequestSignRestoresPlusInData(t *testing.T) {
	spaced := MakeLegacySign(map[string]string{
		"_ver": "v9", "data": "abc def==", "timestamp": "1700000000",
	}, testKeys.Sign)
	plussed := MakeLegacySign(map[string]string{
		"_ver": "v9", "data": "abc+def==", "timestamp": "1700000000",
	}, testKeys.Sign)
	if spaced != plussed {
		t.Fatalf("space and '+' forms disagree: %s vs %s", spaced, plussed)
	}
	if spaced != "66b0fbd9a6f382231d34a51235d41e9e" {
		t.Fatalf("sign = %s", spaced)
	}
}

func TestSignBaseSortsAndSkipsSign(t *testing.T) {
	got := SignBase(map[string]string{
		"timestamp": "1700000000",
		"_ver":      "v9",
		"data":      "AAA",
		"sign":      "should be ignored",
	}, "")
	want := "_ver=v9&data=AAA&timestamp=1700000000"
	if got != want {
		t.Fatalf("base = %q, want %q", got, want)
	}
}

func TestResponseSignMatchesBackend(t *testing.T) {
	got := MakeResponseSign(goldenCipher, goldenTimestamp, testKeys.Sign)
	if got != goldenResponseSign {
		t.Fatalf("sign = %s, want %s", got, goldenResponseSign)
	}
}

// The backend hardcodes the response field order; sorting {data, errcode,
// timestamp} happens to produce the same string, which is why the two agree.
func TestResponseSignEqualsSortedFieldSign(t *testing.T) {
	fixed := MakeResponseSign(goldenCipher, goldenTimestamp, testKeys.Sign)
	sorted := MakeLegacySign(map[string]string{
		"data":      goldenCipher,
		"errcode":   "0",
		"timestamp": "1700000000",
	}, testKeys.Sign)
	if fixed != sorted {
		t.Fatalf("fixed = %s, sorted = %s", fixed, sorted)
	}
}

// The recipe is md5 of the *hex text* of the sha256, not of its raw bytes.
func TestSha256ThenMD5MatchesReferenceRecipe(t *testing.T) {
	got := Sha256ThenMD5("appId=aksm&data=ABC&timestamp=1770000000secret")
	if got != "e5377ac4f8ed5860a687fb9df7c53bb9" {
		t.Fatalf("hash = %s", got)
	}
}

func TestCFBRoundTripBothEncodings(t *testing.T) {
	plain := `{"order_id":"fs_202605300001","pay_money":"10.00"}`

	hexOut, err := EncryptCFBHex(plain, "cfb-secret")
	if err != nil {
		t.Fatalf("EncryptCFBHex() error = %v", err)
	}
	if hexOut != strings.ToUpper(hexOut) {
		t.Fatalf("hex output must be uppercase: %s", hexOut)
	}
	back, err := DecryptCFBHex(hexOut, "cfb-secret")
	if err != nil || back != plain {
		t.Fatalf("hex round trip = %q, err = %v", back, err)
	}

	b64Out, err := EncryptCFBBase64(plain, "cfb-secret")
	if err != nil {
		t.Fatalf("EncryptCFBBase64() error = %v", err)
	}
	back, err = DecryptCFBBase64(b64Out, "cfb-secret")
	if err != nil || back != plain {
		t.Fatalf("base64 round trip = %q, err = %v", back, err)
	}
}

// A random IV is prefixed on every call, so two encryptions must differ.
func TestCFBUsesFreshIV(t *testing.T) {
	first, _ := EncryptCFBHex("same input", "cfb-secret")
	second, _ := EncryptCFBHex("same input", "cfb-secret")
	if first == second {
		t.Fatal("two encryptions produced the same cipher text — the IV is not random")
	}
}

func TestGCMRoundTripAndTamperDetection(t *testing.T) {
	const key = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI"
	plain := []byte(`{"register_user_count":2}`)

	encrypted, err := EncryptGCM(plain, key)
	if err != nil {
		t.Fatalf("EncryptGCM() error = %v", err)
	}
	if strings.Contains(encrypted, "=") {
		t.Fatalf("output must be unpadded base64: %s", encrypted)
	}
	decrypted, err := DecryptGCM(encrypted, key)
	if err != nil || string(decrypted) != string(plain) {
		t.Fatalf("round trip = %q, err = %v", decrypted, err)
	}

	tampered := []byte(encrypted)
	tampered[len(tampered)-1] ^= 'A' ^ 'B'
	if _, err := DecryptGCM(string(tampered), key); err == nil {
		t.Fatal("expected authentication to reject a tampered cipher text")
	}
}

func TestGCMRejectsShortKey(t *testing.T) {
	if _, err := EncryptGCM([]byte("x"), "c2hvcnQ"); err == nil {
		t.Fatal("expected a length error for a key that is not 32 bytes")
	}
}
