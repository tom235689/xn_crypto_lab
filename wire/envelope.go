package wire

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Envelope is the outer, unencrypted layer of an app API message.
// Requests arrive as `_ver=..&timestamp=..&data=..&sign=..` (form) or as the
// equivalent JSON object; responses are always JSON with an errcode.
type Envelope struct {
	Version   string `json:"ver"`
	Data      string `json:"data"`
	Timestamp int64  `json:"timestamp"`
	Sign      string `json:"sign"`
	ErrCode   *int   `json:"errcode,omitempty"`
	Format    string `json:"format"` // "form" | "json" | "raw"
}

// BuildRequest produces exactly what the Flutter client posts.
func BuildRequest(plain []byte, keys KeySet, timestamp int64) (*Envelope, map[string]string, error) {
	data, err := EncryptCBCBase64(plain, keys)
	if err != nil {
		return nil, nil, err
	}
	if timestamp <= 0 {
		timestamp = time.Now().Unix()
	}
	values := map[string]string{
		"_ver":      keys.Version,
		"data":      data,
		"timestamp": strconv.FormatInt(timestamp, 10),
	}
	sign := MakeLegacySign(values, keys.Sign)
	return &Envelope{
		Version:   keys.Version,
		Data:      data,
		Timestamp: timestamp,
		Sign:      sign,
		Format:    "form",
	}, values, nil
}

// FormBody renders the request the way stong_crypto.dart orders its fields.
// The base64 `data` is intentionally left unescaped — that is what the client
// really sends, and the backend compensates for the resulting '+' -> ' '.
func (e *Envelope) FormBody() string {
	return fmt.Sprintf("_ver=%s&timestamp=%d&data=%s&sign=%s",
		e.Version, e.Timestamp, e.Data, e.Sign)
}

// FormBodyEncoded is the same body with `data` percent-encoded — safe to
// replay through tools that would otherwise mangle '+'.
func (e *Envelope) FormBodyEncoded() string {
	return fmt.Sprintf("_ver=%s&timestamp=%d&data=%s&sign=%s",
		url.QueryEscape(e.Version), e.Timestamp, url.QueryEscape(e.Data), e.Sign)
}

// JSONBody renders the request as the JSON object variant the middleware also
// accepts (parseAppSecurityEnvelope branches on a leading '{').
func (e *Envelope) JSONBody() string {
	body, _ := json.Marshal(map[string]any{
		"_ver":      e.Version,
		"timestamp": e.Timestamp,
		"data":      e.Data,
		"sign":      e.Sign,
	})
	return string(body)
}

// BuildResponse produces the reply envelope written by
// middleware.encryptAppResponseBodyChunks. The field order is fixed because
// the sign is computed over that exact byte layout.
func BuildResponse(plain []byte, keys KeySet, timestamp int64) (*Envelope, string, error) {
	data, err := EncryptCBCBase64(plain, keys)
	if err != nil {
		return nil, "", err
	}
	if timestamp <= 0 {
		timestamp = time.Now().Unix()
	}
	sign := MakeResponseSign(data, timestamp, keys.Sign)
	zero := 0
	envelope := &Envelope{
		Version:   keys.Version,
		Data:      data,
		Timestamp: timestamp,
		Sign:      sign,
		ErrCode:   &zero,
		Format:    "json",
	}
	body := `{"data":"` + data + `","errcode":0,"sign":"` + sign + `","timestamp":` +
		strconv.FormatInt(timestamp, 10) + `}`
	return envelope, body, nil
}

// ParseEnvelope accepts a form body, a JSON envelope, or a bare base64 blob
// and normalises it. Bare input is reported as format "raw" so the caller
// knows there is no signature to check.
func ParseEnvelope(input string) (*Envelope, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("input is empty")
	}

	if strings.HasPrefix(trimmed, "{") {
		var raw map[string]any
		if err := json.Unmarshal([]byte(trimmed), &raw); err != nil {
			return nil, fmt.Errorf("input looks like JSON but does not parse: %w", err)
		}
		envelope := &Envelope{
			Version:   stringField(raw, "_ver", "ver", "version"),
			Data:      stringField(raw, "data"),
			Sign:      stringField(raw, "sign"),
			Timestamp: intField(raw, "timestamp"),
			Format:    "json",
		}
		if code, ok := raw["errcode"]; ok {
			value := int(toFloat(code))
			envelope.ErrCode = &value
		}
		if envelope.Data == "" {
			return nil, errors.New(`JSON envelope has no "data" field`)
		}
		return envelope, nil
	}

	// A form body must contain a data= field; anything else is a bare blob.
	if strings.Contains(trimmed, "data=") {
		values, err := url.ParseQuery(trimmed)
		if err != nil {
			return nil, fmt.Errorf("form body does not parse: %w", err)
		}
		envelope := &Envelope{
			Version: values.Get("_ver"),
			Data:    values.Get("data"),
			Sign:    values.Get("sign"),
			Format:  "form",
		}
		if raw := strings.TrimSpace(values.Get("timestamp")); raw != "" {
			envelope.Timestamp, _ = strconv.ParseInt(raw, 10, 64)
		}
		if envelope.Data == "" {
			return nil, errors.New(`form body has no "data" value`)
		}
		return envelope, nil
	}

	return &Envelope{Data: trimmed, Format: "raw"}, nil
}

// SignCheck reports how an envelope's signature verified.
type SignCheck struct {
	Checked  bool   `json:"checked"`
	OK       bool   `json:"ok"`
	Kind     string `json:"kind"` // "request" | "response"
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Base     string `json:"base"`
	Detail   string `json:"detail"`
}

// VerifyEnvelope recomputes the signature. Responses carry an errcode and are
// signed over a fixed layout; requests are signed over their sorted fields.
func VerifyEnvelope(envelope *Envelope, keys KeySet) SignCheck {
	if envelope.Sign == "" {
		return SignCheck{Detail: "no sign field present — nothing to verify"}
	}

	if envelope.ErrCode != nil {
		base := ResponseSignBase(NormalizeCipherText(envelope.Data), envelope.Timestamp, keys.Sign)
		expected := Sha256ThenMD5(base)
		return SignCheck{
			Checked:  true,
			OK:       expected == envelope.Sign,
			Kind:     "response",
			Expected: expected,
			Actual:   envelope.Sign,
			Base:     maskSecret(base, keys.Sign),
			Detail:   "md5(hex(sha256(base))) over the fixed response layout",
		}
	}

	values := map[string]string{"data": envelope.Data}
	if envelope.Version != "" {
		values["_ver"] = envelope.Version
	}
	if envelope.Timestamp != 0 {
		values["timestamp"] = strconv.FormatInt(envelope.Timestamp, 10)
	}
	base := SignBase(values, keys.Sign)
	expected := Sha256ThenMD5(base)
	return SignCheck{
		Checked:  true,
		OK:       expected == envelope.Sign,
		Kind:     "request",
		Expected: expected,
		Actual:   envelope.Sign,
		Base:     maskSecret(base, keys.Sign),
		Detail:   "md5(hex(sha256(sorted fields + signKey)))",
	}
}

// TimestampCheck mirrors middleware.validTimestamp (default skew 300s).
type TimestampCheck struct {
	Present bool   `json:"present"`
	Value   int64  `json:"value"`
	SkewSec int64  `json:"skewSec"`
	Fresh   bool   `json:"fresh"`
	ISO     string `json:"iso"`
}

// CheckTimestamp compares an envelope timestamp against now.
func CheckTimestamp(timestamp int64, maxSkewSeconds int64) TimestampCheck {
	if timestamp <= 0 {
		return TimestampCheck{}
	}
	skew := time.Now().Unix() - timestamp
	return TimestampCheck{
		Present: true,
		Value:   timestamp,
		SkewSec: skew,
		Fresh:   math.Abs(float64(skew)) <= float64(maxSkewSeconds),
		ISO:     time.Unix(timestamp, 0).Format("2006-01-02 15:04:05 -0700"),
	}
}

// Attempt is one auto-detect trial.
type Attempt struct {
	PresetID string `json:"presetId"`
	Label    string `json:"label"`
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
}

// Detect tries every candidate profile against a cipher text and returns the
// first that both decrypts and yields plausible text, plus the full trail.
// A profile whose version matches the envelope's `_ver` is tried first.
func Detect(cipherText string, candidates []Preset, preferVersion string) (Preset, []byte, []Attempt, error) {
	ordered := make([]Preset, 0, len(candidates))
	if preferVersion != "" {
		for _, preset := range candidates {
			if preset.KeySet.Version == preferVersion {
				ordered = append(ordered, preset)
			}
		}
	}
	for _, preset := range candidates {
		if preferVersion == "" || preset.KeySet.Version != preferVersion {
			ordered = append(ordered, preset)
		}
	}

	attempts := make([]Attempt, 0, len(ordered))
	var bestPreset Preset
	var bestPlain []byte
	for _, preset := range ordered {
		plain, err := DecryptCBCBase64(cipherText, preset.KeySet)
		attempt := Attempt{PresetID: preset.ID, Label: preset.Label, OK: err == nil}
		if err != nil {
			attempt.Error = err.Error()
			attempts = append(attempts, attempt)
			continue
		}
		attempts = append(attempts, attempt)
		// Padding can validate by chance (1/256), so prefer a hit that also
		// looks like the JSON/text these endpoints actually carry.
		if looksLikeText(plain) {
			return preset, plain, attempts, nil
		}
		if bestPlain == nil {
			bestPreset, bestPlain = preset, plain
		}
	}
	if bestPlain != nil {
		return bestPreset, bestPlain, attempts, nil
	}
	return Preset{}, nil, attempts, errors.New("no known key profile could decrypt this payload")
}

func looksLikeText(value []byte) bool {
	if len(value) == 0 {
		return false
	}
	printable := 0
	for _, b := range value {
		if b == '\t' || b == '\n' || b == '\r' || (b >= 0x20 && b < 0x7f) || b >= 0x80 {
			printable++
		}
	}
	return float64(printable)/float64(len(value)) > 0.9
}

// MarshalPayload reproduces stong_crypto.dart's marshalLegacyPayload key
// order: a fixed priority prefix, then everything else alphabetically. The
// backend does not care, but byte-identical output makes captured client
// requests reproducible here.
func MarshalPayload(payload map[string]any) ([]byte, error) {
	priority := []string{"oauth_id", "bundle_id", "version", "oauth_type", "trace_id", "aff_x_code"}
	keys := make([]string, 0, len(payload))
	seen := map[string]bool{}
	for _, key := range priority {
		if _, ok := payload[key]; ok {
			keys = append(keys, key)
			seen[key] = true
		}
	}
	rest := make([]string, 0, len(payload))
	for key := range payload {
		if !seen[key] {
			rest = append(rest, key)
		}
	}
	sort.Strings(rest)
	keys = append(keys, rest...)

	var builder strings.Builder
	builder.WriteByte('{')
	for index, key := range keys {
		if index > 0 {
			builder.WriteByte(',')
		}
		name, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		value, err := json.Marshal(payload[key])
		if err != nil {
			return nil, err
		}
		builder.Write(name)
		builder.WriteByte(':')
		builder.Write(value)
	}
	builder.WriteByte('}')
	return []byte(builder.String()), nil
}

// maskSecret hides the appended sign key when the base string is displayed.
func maskSecret(base, secret string) string {
	if secret == "" {
		return base
	}
	return strings.ReplaceAll(base, secret, "«signKey»")
}

func stringField(raw map[string]any, names ...string) string {
	for _, name := range names {
		if value, ok := raw[name].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func intField(raw map[string]any, name string) int64 {
	switch value := raw[name].(type) {
	case float64:
		return int64(value)
	case string:
		parsed, _ := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		return parsed
	default:
		return 0
	}
}

func toFloat(value any) float64 {
	switch typed := value.(type) {
	case float64:
		return typed
	case string:
		parsed, _ := strconv.ParseFloat(strings.TrimSpace(typed), 64)
		return parsed
	default:
		return 0
	}
}
