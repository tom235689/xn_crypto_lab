package wire

import (
	"strconv"
	"strings"
	"testing"
)

func TestBuildRequestProducesTheClientBody(t *testing.T) {
	envelope, _, err := BuildRequest([]byte(goldenPlain), testKeys, goldenTimestamp)
	if err != nil {
		t.Fatalf("BuildRequest() error = %v", err)
	}

	want := "_ver=v9&timestamp=1700000000&data=" + goldenCipher + "&sign=" + goldenRequestSign
	if got := envelope.FormBody(); got != want {
		t.Fatalf("body = %q\nwant  %q", got, want)
	}
}

// The client leaves base64 unescaped in the body; the convenience variant
// escapes it so replays through curl or Postman survive.
func TestFormBodyKeepsPlusRawAndEncodedVariantEscapesIt(t *testing.T) {
	plain, _ := plaintextWhoseCipherHasPlus(t)
	envelope, _, err := BuildRequest([]byte(plain), testKeys, goldenTimestamp)
	if err != nil {
		t.Fatalf("BuildRequest() error = %v", err)
	}
	if !strings.Contains(envelope.FormBody(), "+") {
		t.Fatalf("expected an unescaped '+' in %q", envelope.FormBody())
	}
	if strings.Contains(envelope.FormBodyEncoded(), "+") {
		t.Fatalf("the encoded variant must escape '+': %q", envelope.FormBodyEncoded())
	}
	if !strings.Contains(envelope.FormBodyEncoded(), "%2B") {
		t.Fatalf("expected %%2B in %q", envelope.FormBodyEncoded())
	}
}

// plaintextWhoseCipherHasPlus finds a fixture whose base64 carries the
// character that form decoding mangles. AES is deterministic here, so the
// search always lands on the same input.
func plaintextWhoseCipherHasPlus(t *testing.T) (string, string) {
	t.Helper()
	for index := 0; index < 500; index++ {
		plain := `{"page":` + strconv.Itoa(index) + `}`
		cipher, err := EncryptCBCBase64([]byte(plain), testKeys)
		if err != nil {
			t.Fatalf("EncryptCBCBase64() error = %v", err)
		}
		if strings.Contains(cipher, "+") {
			return plain, cipher
		}
	}
	t.Fatal("no fixture produced a '+' in its base64")
	return "", ""
}

func TestBuildResponseProducesTheBackendBody(t *testing.T) {
	envelope, body, err := BuildResponse([]byte(goldenPlain), testKeys, goldenTimestamp)
	if err != nil {
		t.Fatalf("BuildResponse() error = %v", err)
	}
	want := `{"data":"` + goldenCipher + `","errcode":0,"sign":"` + goldenResponseSign +
		`","timestamp":1700000000}`
	if body != want {
		t.Fatalf("body = %q\nwant  %q", body, want)
	}
	if envelope.ErrCode == nil || *envelope.ErrCode != 0 {
		t.Fatal("response envelope must carry errcode 0")
	}
}

func TestParseEnvelopeAcceptsEveryShape(t *testing.T) {
	cases := []struct {
		name       string
		input      string
		wantFormat string
		wantVer    string
		wantTime   int64
	}{
		{
			name:       "form body",
			input:      "_ver=v2&timestamp=1700000000&data=AAA&sign=deadbeef",
			wantFormat: "form", wantVer: "v2", wantTime: 1700000000,
		},
		{
			name:       "json request",
			input:      `{"_ver":"v1","timestamp":1700000000,"data":"AAA","sign":"deadbeef"}`,
			wantFormat: "json", wantVer: "v1", wantTime: 1700000000,
		},
		{
			name:       "json response",
			input:      `{"data":"AAA","errcode":0,"sign":"deadbeef","timestamp":1700000000}`,
			wantFormat: "json", wantTime: 1700000000,
		},
		{
			name:       "bare cipher text",
			input:      "  AAA  ",
			wantFormat: "raw",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			envelope, err := ParseEnvelope(testCase.input)
			if err != nil {
				t.Fatalf("ParseEnvelope() error = %v", err)
			}
			if envelope.Format != testCase.wantFormat {
				t.Fatalf("format = %s, want %s", envelope.Format, testCase.wantFormat)
			}
			if envelope.Version != testCase.wantVer {
				t.Fatalf("_ver = %q, want %q", envelope.Version, testCase.wantVer)
			}
			if envelope.Timestamp != testCase.wantTime {
				t.Fatalf("timestamp = %d, want %d", envelope.Timestamp, testCase.wantTime)
			}
		})
	}
}

// A timestamp arriving as a quoted string is normal for form bodies.
func TestParseEnvelopeAcceptsStringTimestamp(t *testing.T) {
	envelope, err := ParseEnvelope(`{"data":"AAA","timestamp":"1700000000"}`)
	if err != nil {
		t.Fatalf("ParseEnvelope() error = %v", err)
	}
	if envelope.Timestamp != 1700000000 {
		t.Fatalf("timestamp = %d", envelope.Timestamp)
	}
}

func TestVerifyEnvelopeRoundTrip(t *testing.T) {
	// Use a fixture whose base64 contains '+', so parsing the form body puts
	// the sign check through the same ' ' repair the backend needs.
	plusPlain, _ := plaintextWhoseCipherHasPlus(t)
	request, _, _ := BuildRequest([]byte(plusPlain), testKeys, goldenTimestamp)
	parsed, err := ParseEnvelope(request.FormBody())
	if err != nil {
		t.Fatalf("ParseEnvelope() error = %v", err)
	}
	if !strings.Contains(parsed.Data, " ") {
		t.Fatal("expected url.ParseQuery to have turned '+' into ' '")
	}
	check := VerifyEnvelope(parsed, testKeys)
	if !check.Checked || !check.OK {
		t.Fatalf("request sign check failed: %+v", check)
	}
	if check.Kind != "request" {
		t.Fatalf("kind = %s", check.Kind)
	}
	if strings.Contains(check.Base, testKeys.Sign) {
		t.Fatal("the displayed signed string must not leak the sign key")
	}

	_, body, _ := BuildResponse([]byte(goldenPlain), testKeys, goldenTimestamp)
	parsedResponse, err := ParseEnvelope(body)
	if err != nil {
		t.Fatalf("ParseEnvelope() error = %v", err)
	}
	check = VerifyEnvelope(parsedResponse, testKeys)
	if !check.Checked || !check.OK || check.Kind != "response" {
		t.Fatalf("response sign check failed: %+v", check)
	}
}

func TestVerifyEnvelopeDetectsATamperedSign(t *testing.T) {
	envelope, _ := ParseEnvelope(
		"_ver=v9&timestamp=1700000000&data=" + goldenCipher + "&sign=00000000000000000000000000000000")
	check := VerifyEnvelope(envelope, testKeys)
	if !check.Checked || check.OK {
		t.Fatalf("expected a mismatch, got %+v", check)
	}
}

func TestCheckTimestampFlagsStaleRequests(t *testing.T) {
	if got := CheckTimestamp(0, 300); got.Present {
		t.Fatal("a missing timestamp must not be reported as present")
	}
	stale := CheckTimestamp(goldenTimestamp, 300)
	if !stale.Present || stale.Fresh {
		t.Fatalf("a 2023 timestamp should be stale: %+v", stale)
	}
}

func TestDetectPicksTheRightProfile(t *testing.T) {
	other := KeySet{Version: "v8", Key: "aaaaaaaaaaaaaaaa", IV: "bbbbbbbbbbbbbbbb", Sign: "aaaaaaaaaaaaaaaa"}
	candidates := []Preset{
		{ID: "other", Label: "other", KeySet: other},
		{ID: "test", Label: "test", KeySet: testKeys},
	}

	found, plain, attempts, err := Detect(goldenCipher, candidates, "")
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if found.ID != "test" {
		t.Fatalf("picked %s, want test", found.ID)
	}
	if string(plain) != goldenPlain {
		t.Fatalf("plain = %q", plain)
	}
	if len(attempts) == 0 {
		t.Fatal("expected the attempt trail to be reported")
	}
}

func TestDetectReportsFailureWhenNothingFits(t *testing.T) {
	candidates := []Preset{{
		ID:     "other",
		KeySet: KeySet{Version: "v8", Key: "aaaaaaaaaaaaaaaa", IV: "bbbbbbbbbbbbbbbb"},
	}}
	if _, _, attempts, err := Detect("////////////////////////", candidates, ""); err == nil {
		t.Fatalf("expected failure, attempts = %+v", attempts)
	}
}

// The client emits a fixed priority prefix before the alphabetical tail, so
// a replayed request has to be byte-identical.
func TestMarshalPayloadUsesClientKeyOrder(t *testing.T) {
	got, err := MarshalPayload(map[string]any{
		"zebra":      1,
		"version":    "1.9.2",
		"oauth_id":   "device-1",
		"alpha":      "a",
		"oauth_type": "android",
	})
	if err != nil {
		t.Fatalf("MarshalPayload() error = %v", err)
	}
	want := `{"oauth_id":"device-1","version":"1.9.2","oauth_type":"android","alpha":"a","zebra":1}`
	if string(got) != want {
		t.Fatalf("payload = %s\nwant     %s", got, want)
	}
}

func TestKeySetValidRejectsWrongLengths(t *testing.T) {
	if (KeySet{Key: "short", IV: "fedcba9876543210"}).Valid() {
		t.Fatal("a 5-byte key must be rejected")
	}
	if !testKeys.Valid() {
		t.Fatal("the 16/16 test key set must be accepted")
	}
}
