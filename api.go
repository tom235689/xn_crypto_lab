package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"xn-crypto-lab/wire"
)

// execRequest is the single shape every tool in the UI posts to /api/exec.
type execRequest struct {
	Op        string `json:"op"`
	Input     string `json:"input"`
	Profile   string `json:"profile"` // preset id, or "auto"/"custom"
	Key       string `json:"key"`
	IV        string `json:"iv"`
	Sign      string `json:"sign"`
	Version   string `json:"version"`
	Secret    string `json:"secret"`    // CFB / GCM secret
	Client    string `json:"client"`    // report sign
	Timestamp int64  `json:"timestamp"` // 0 = now
	MaxSkew   int64  `json:"maxSkew"`
	SortKeys  bool   `json:"sortKeys"` // apply marshalLegacyPayload ordering
}

// panel is one labelled block of output in the result column.
type panel struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	Lang  string `json:"lang"` // "json" | "text" | "url"
	Note  string `json:"note,omitempty"`
	Copy  bool   `json:"copy"`
}

// execResponse is what the UI renders.
type execResponse struct {
	OK        bool                 `json:"ok"`
	Error     string               `json:"error,omitempty"`
	Headline  string               `json:"headline,omitempty"`
	Profile   *wire.Preset         `json:"profile,omitempty"`
	Panels    []panel              `json:"panels"`
	Sign      *wire.SignCheck      `json:"sign,omitempty"`
	Time      *wire.TimestampCheck `json:"time,omitempty"`
	Attempts  []wire.Attempt       `json:"attempts,omitempty"`
	Steps     []string             `json:"steps,omitempty"`
	ElapsedMS float64              `json:"elapsedMs"`
}

func fail(format string, args ...any) execResponse {
	return execResponse{OK: false, Error: fmt.Sprintf(format, args...)}
}

// exec dispatches one tool invocation.
func (s *server) exec(req execRequest) execResponse {
	started := time.Now()
	result := s.dispatch(req)
	result.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return result
}

func (s *server) dispatch(req execRequest) execResponse {
	if strings.TrimSpace(req.Input) == "" {
		return fail("nothing to do — the input is empty")
	}
	switch req.Op {
	case "request.encrypt":
		return s.requestEncrypt(req)
	case "request.decrypt":
		return s.envelopeDecrypt(req, "request")
	case "response.encrypt":
		return s.responseEncrypt(req)
	case "response.decrypt":
		return s.envelopeDecrypt(req, "response")
	case "cbc.encrypt":
		return s.cbcEncrypt(req)
	case "cbc.decrypt":
		return s.cbcDecrypt(req)
	case "cfb.encrypt":
		return s.cfbEncrypt(req)
	case "cfb.decrypt":
		return s.cfbDecrypt(req)
	case "gcm.encrypt":
		return s.gcmEncrypt(req)
	case "gcm.decrypt":
		return s.gcmDecrypt(req)
	case "sign.legacy":
		return s.signLegacy(req)
	case "sign.response":
		return s.signResponse(req)
	case "sign.report":
		return s.signReport(req)
	default:
		return fail("unknown operation %q", req.Op)
	}
}

// resolveKeys turns the profile selector plus the custom fields into a KeySet.
func (s *server) resolveKeys(req execRequest) (wire.KeySet, *wire.Preset, error) {
	if req.Profile == "custom" || req.Profile == "" {
		keys := wire.KeySet{
			Version: strings.TrimSpace(req.Version),
			Key:     req.Key,
			IV:      req.IV,
			Sign:    req.Sign,
		}
		if keys.Sign == "" {
			keys.Sign = keys.Key
		}
		if !keys.Valid() {
			return keys, nil, fmt.Errorf("custom key and iv must each be exactly 16 bytes (got key=%d iv=%d)",
				len(keys.Key), len(keys.IV))
		}
		return keys, nil, nil
	}
	preset, ok := s.catalog.ByID(req.Profile)
	if !ok {
		return wire.KeySet{}, nil, fmt.Errorf("unknown key profile %q", req.Profile)
	}
	return preset.KeySet, &preset, nil
}

// ---------------------------------------------------------------------------
// App API envelope
// ---------------------------------------------------------------------------

func (s *server) requestEncrypt(req execRequest) execResponse {
	keys, preset, err := s.resolveKeys(req)
	if err != nil {
		return fail("%s", err)
	}

	plain, note, err := normalisePlaintext(req.Input, req.SortKeys)
	if err != nil {
		return fail("%s", err)
	}

	envelope, values, err := wire.BuildRequest(plain, keys, req.Timestamp)
	if err != nil {
		return fail("encryption failed: %s", err)
	}

	steps := []string{
		fmt.Sprintf("plaintext %d bytes → PKCS#7 pad → AES-128-CBC (key/iv from profile %s)", len(plain), labelOf(preset, keys)),
		"cipher bytes → standard base64 → `data`",
		"sign = md5(hex(sha256(\"_ver=..&data=..&timestamp=..\" + signKey)))",
	}

	check := wire.VerifyEnvelope(envelope, keys)
	timeCheck := wire.CheckTimestamp(envelope.Timestamp, skewOr(req.MaxSkew))

	return execResponse{
		OK:       true,
		Headline: "Request body ready — POST as application/x-www-form-urlencoded",
		Profile:  preset,
		Sign:     &check,
		Time:     &timeCheck,
		Steps:    steps,
		Panels: []panel{
			{Title: "POST body (as the client sends it)", Body: envelope.FormBody(), Lang: "url", Copy: true,
				Note: note + "`data` is left unescaped, exactly like the Flutter client"},
			{Title: "data (base64 cipher text)", Body: envelope.Data, Lang: "text", Copy: true},
			{Title: "sign", Body: envelope.Sign, Lang: "text", Copy: true},
			{Title: "POST body (percent-encoded `data`)", Body: envelope.FormBodyEncoded(), Lang: "url", Copy: true,
				Note: "use this in curl/Postman so '+' survives the round trip"},
			{Title: "JSON envelope variant", Body: envelope.JSONBody(), Lang: "json", Copy: true,
				Note: "the middleware accepts this shape too"},
			{Title: "signed string", Body: wire.SignBase(values, "«signKey»"), Lang: "text"},
		},
	}
}

func (s *server) responseEncrypt(req execRequest) execResponse {
	keys, preset, err := s.resolveKeys(req)
	if err != nil {
		return fail("%s", err)
	}

	plain, note, err := normalisePlaintext(req.Input, false)
	if err != nil {
		return fail("%s", err)
	}

	envelope, body, err := wire.BuildResponse(plain, keys, req.Timestamp)
	if err != nil {
		return fail("encryption failed: %s", err)
	}

	check := wire.VerifyEnvelope(envelope, keys)
	timeCheck := wire.CheckTimestamp(envelope.Timestamp, skewOr(req.MaxSkew))

	return execResponse{
		OK:       true,
		Headline: "Response envelope ready — this is what the backend writes back",
		Profile:  preset,
		Sign:     &check,
		Time:     &timeCheck,
		Steps: []string{
			fmt.Sprintf("handler JSON %d bytes → PKCS#7 pad → AES-128-CBC → base64", len(plain)),
			"sign = md5(hex(sha256(\"data=..&errcode=0&timestamp=..\" + signKey)))",
			"fields are emitted in a fixed order — the sign covers that exact layout",
		},
		Panels: []panel{
			{Title: "Response body", Body: body, Lang: "json", Copy: true, Note: note},
			{Title: "data (base64 cipher text)", Body: envelope.Data, Lang: "text", Copy: true},
			{Title: "sign", Body: envelope.Sign, Lang: "text", Copy: true},
			{Title: "signed string", Body: wire.ResponseSignBase(envelope.Data, envelope.Timestamp, "«signKey»"), Lang: "text"},
		},
	}
}

// envelopeDecrypt handles both directions: it parses whatever was pasted,
// picks a key profile (auto-detecting when asked) and unwraps the payload.
func (s *server) envelopeDecrypt(req execRequest, kind string) execResponse {
	envelope, err := wire.ParseEnvelope(req.Input)
	if err != nil {
		return fail("%s", err)
	}

	var (
		keys     wire.KeySet
		preset   *wire.Preset
		plain    []byte
		attempts []wire.Attempt
	)

	if req.Profile == "auto" {
		candidates := s.catalog.All()
		if len(candidates) == 0 {
			return fail("auto-detect has no key profiles to try — point the tool at the project with -project, or enter a key manually")
		}
		found, decrypted, trail, detectErr := wire.Detect(envelope.Data, candidates, envelope.Version)
		attempts = trail
		if detectErr != nil {
			return execResponse{
				OK:       false,
				Error:    detectErr.Error(),
				Attempts: trail,
			}
		}
		keys, plain = found.KeySet, decrypted
		preset = &found
	} else {
		resolved, resolvedPreset, resolveErr := s.resolveKeys(req)
		if resolveErr != nil {
			return fail("%s", resolveErr)
		}
		keys, preset = resolved, resolvedPreset
		plain, err = wire.DecryptCBCBase64(envelope.Data, keys)
		if err != nil {
			return fail("decryption failed: %s", err)
		}
	}

	// The envelope's own _ver wins for signature purposes; a raw blob has none.
	signKeys := keys
	if envelope.Version != "" {
		signKeys.Version = envelope.Version
	}
	check := wire.VerifyEnvelope(envelope, signKeys)
	timeCheck := wire.CheckTimestamp(envelope.Timestamp, skewOr(req.MaxSkew))

	panels := []panel{
		{Title: "Decrypted payload", Body: prettyJSON(plain), Lang: "json", Copy: true,
			Note: fmt.Sprintf("%d bytes", len(plain))},
	}
	if compact := string(plain); compact != prettyJSON(plain) {
		panels = append(panels, panel{Title: "Raw payload (as transmitted)", Body: compact, Lang: "text", Copy: true})
	}
	panels = append(panels, panel{
		Title: "Parsed envelope",
		Lang:  "json",
		Body: mustJSON(map[string]any{
			"format":    envelope.Format,
			"_ver":      envelope.Version,
			"timestamp": envelope.Timestamp,
			"sign":      envelope.Sign,
			"errcode":   envelope.ErrCode,
			"dataLen":   len(wire.NormalizeCipherText(envelope.Data)),
		}),
	})

	headline := "Decrypted"
	switch {
	case envelope.Format == "raw":
		headline = "Decrypted a bare cipher text (no envelope, so no signature to check)"
	case kind == "response":
		headline = "Response decrypted"
	default:
		headline = "Request decrypted"
	}

	return execResponse{
		OK:       true,
		Headline: headline,
		Profile:  preset,
		Sign:     &check,
		Time:     &timeCheck,
		Attempts: attempts,
		Panels:   panels,
	}
}

// ---------------------------------------------------------------------------
// Raw AES-128-CBC (media payloads: images, novel chapters, m3u8, secrets)
// ---------------------------------------------------------------------------

func (s *server) cbcEncrypt(req execRequest) execResponse {
	keys, preset, err := s.resolveKeys(req)
	if err != nil {
		return fail("%s", err)
	}
	encrypted, err := wire.EncryptCBCBase64([]byte(req.Input), keys)
	if err != nil {
		return fail("encryption failed: %s", err)
	}
	raw, _ := base64.StdEncoding.DecodeString(encrypted)
	return execResponse{
		OK:       true,
		Headline: "AES-128-CBC / PKCS#7",
		Profile:  preset,
		Panels: []panel{
			{Title: "base64", Body: encrypted, Lang: "text", Copy: true},
			{Title: "hex (lowercase)", Body: hex.EncodeToString(raw), Lang: "text", Copy: true,
				Note: "image responses arrive as hex text on some routes"},
		},
	}
}

func (s *server) cbcDecrypt(req execRequest) execResponse {
	input := strings.TrimSpace(req.Input)
	// Media routes ship the same cipher as either base64 or hex text.
	if decoded, ok := decodeHexText(input); ok {
		input = base64.StdEncoding.EncodeToString(decoded)
	}

	if req.Profile == "auto" {
		candidates := s.catalog.All()
		if len(candidates) == 0 {
			return fail("auto-detect has no key profiles to try")
		}
		found, plain, attempts, detectErr := wire.Detect(input, candidates, "")
		if detectErr != nil {
			return execResponse{OK: false, Error: detectErr.Error(), Attempts: attempts}
		}
		return execResponse{
			OK:       true,
			Headline: "Decrypted with " + found.Label,
			Profile:  &found,
			Attempts: attempts,
			Panels:   plainPanels(plain),
		}
	}

	keys, preset, err := s.resolveKeys(req)
	if err != nil {
		return fail("%s", err)
	}
	plain, err := wire.DecryptCBCBase64(input, keys)
	if err != nil {
		return fail("decryption failed: %s", err)
	}
	return execResponse{OK: true, Headline: "AES-128-CBC / PKCS#7", Profile: preset, Panels: plainPanels(plain)}
}

// ---------------------------------------------------------------------------
// LibCrypt AES-256-CFB and AES-256-GCM (server-to-server APIs)
// ---------------------------------------------------------------------------

func (s *server) cfbEncrypt(req execRequest) execResponse {
	if req.Secret == "" {
		return fail("this cipher needs a secret — it derives the key with EVP_BytesToKey(md5)")
	}
	hexOut, err := wire.EncryptCFBHex(req.Input, req.Secret)
	if err != nil {
		return fail("encryption failed: %s", err)
	}
	b64Out, err := wire.EncryptCFBBase64(req.Input, req.Secret)
	if err != nil {
		return fail("encryption failed: %s", err)
	}
	return execResponse{
		OK:       true,
		Headline: "AES-256-CFB with a random IV prefix",
		Steps: []string{
			"key = EVP_BytesToKey(md5, secret) → 32 bytes",
			"iv = 16 random bytes, prefixed to the cipher stream",
			"each run produces different output — that is expected",
		},
		Panels: []panel{
			{Title: "hex, uppercase (security.EncryptHex)", Body: hexOut, Lang: "text", Copy: true,
				Note: "union callbacks and play-url tokens use this form"},
			{Title: "base64 (security.EncryptBase64)", Body: b64Out, Lang: "text", Copy: true,
				Note: "the lsj provider uses this form"},
		},
	}
}

func (s *server) cfbDecrypt(req execRequest) execResponse {
	if req.Secret == "" {
		return fail("this cipher needs a secret — it derives the key with EVP_BytesToKey(md5)")
	}
	input := strings.TrimSpace(req.Input)
	// Play-url tokens are "<hex payload>.<hmac>" — keep only the payload.
	if index := strings.Index(input, "."); index > 0 && isHexText(input[:index]) {
		input = input[:index]
	}

	if plain, err := wire.DecryptCFBHex(input, req.Secret); err == nil && looksPrintable(plain) {
		return execResponse{OK: true, Headline: "Decrypted as uppercase hex (security.DecryptHex)",
			Panels: plainPanels([]byte(plain))}
	}
	plain, err := wire.DecryptCFBBase64(input, req.Secret)
	if err != nil {
		return fail("neither hex nor base64 decoded with this secret: %s", err)
	}
	return execResponse{OK: true, Headline: "Decrypted as base64 (security.DecryptBase64)",
		Panels: plainPanels([]byte(plain))}
}

func (s *server) gcmEncrypt(req execRequest) execResponse {
	out, err := wire.EncryptGCM([]byte(req.Input), req.Secret)
	if err != nil {
		return fail("%s", err)
	}
	return execResponse{
		OK:       true,
		Headline: "AES-256-GCM, base64 without padding",
		Steps: []string{
			"secret is base64 and must decode to exactly 32 bytes",
			"output = base64(nonce || ciphertext || tag), '=' stripped",
		},
		Panels: []panel{{Title: "cipher text", Body: out, Lang: "text", Copy: true}},
	}
}

func (s *server) gcmDecrypt(req execRequest) execResponse {
	plain, err := wire.DecryptGCM(req.Input, req.Secret)
	if err != nil {
		return fail("%s", err)
	}
	return execResponse{OK: true, Headline: "AES-256-GCM verified and decrypted", Panels: plainPanels(plain)}
}

// ---------------------------------------------------------------------------
// Signature calculators
// ---------------------------------------------------------------------------

func (s *server) signLegacy(req execRequest) execResponse {
	values, err := flatValues(req.Input)
	if err != nil {
		return fail("%s", err)
	}
	secret := firstNonEmpty(req.Sign, req.Key, req.Secret)
	sign := wire.MakeLegacySign(values, secret)
	given := values["sign"]

	response := execResponse{
		OK:       true,
		Headline: "md5(hex(sha256(sorted \"k=v\" joined by & + signKey)))",
		Panels: []panel{
			{Title: "sign", Body: sign, Lang: "text", Copy: true},
			{Title: "signed string", Body: wire.SignBase(values, "«signKey»"), Lang: "text",
				Note: "keys sorted, \"sign\" skipped, spaces in `data` restored to '+'"},
		},
	}
	if given != "" {
		response.Sign = &wire.SignCheck{Checked: true, OK: given == sign, Kind: "request",
			Expected: sign, Actual: given, Detail: "compared against the sign in your input"}
	}
	return response
}

func (s *server) signResponse(req execRequest) execResponse {
	values, err := flatValues(req.Input)
	if err != nil {
		return fail("%s", err)
	}
	data := values["data"]
	if data == "" {
		return fail(`the input needs a "data" field`)
	}
	timestamp := req.Timestamp
	if timestamp <= 0 {
		timestamp, _ = strconv.ParseInt(values["timestamp"], 10, 64)
	}
	if timestamp <= 0 {
		timestamp = time.Now().Unix()
	}
	secret := firstNonEmpty(req.Sign, req.Key, req.Secret)
	sign := wire.MakeResponseSign(wire.NormalizeCipherText(data), timestamp, secret)

	response := execResponse{
		OK:       true,
		Headline: "Response signature (fixed field layout, not sorted)",
		Panels: []panel{
			{Title: "sign", Body: sign, Lang: "text", Copy: true},
			{Title: "signed string", Body: wire.ResponseSignBase(wire.NormalizeCipherText(data), timestamp, "«signKey»"), Lang: "text"},
		},
	}
	if given := values["sign"]; given != "" {
		response.Sign = &wire.SignCheck{Checked: true, OK: given == sign, Kind: "response",
			Expected: sign, Actual: given, Detail: "compared against the sign in your input"}
	}
	return response
}

func (s *server) signReport(req execRequest) execResponse {
	values, err := flatValues(req.Input)
	if err != nil {
		return fail("%s", err)
	}
	client := firstNonEmpty(req.Client, values["client"], "pwa")
	timestamp := req.Timestamp
	if timestamp <= 0 {
		timestamp, _ = strconv.ParseInt(values["timestamp"], 10, 64)
	}
	if timestamp <= 0 {
		timestamp = time.Now().Unix()
	}
	secret := firstNonEmpty(req.Sign, req.Secret, req.Key)
	sign := wire.MakeReportSign(client, values["data"], timestamp, secret)

	return execResponse{
		OK:       true,
		Headline: "Report signature — CryptoUtil.getReportSign",
		Panels: []panel{
			{Title: "sign", Body: sign, Lang: "text", Copy: true},
			{Title: "body", Body: fmt.Sprintf("client=%s&timestamp=%d&data=%s&sign=%s",
				client, timestamp, values["data"], sign), Lang: "url", Copy: true},
		},
	}
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// normalisePlaintext compacts JSON input so the cipher text matches what a
// real client would send, and can apply the client's key ordering.
func normalisePlaintext(input string, sortKeys bool) ([]byte, string, error) {
	trimmed := strings.TrimSpace(input)
	if !strings.HasPrefix(trimmed, "{") {
		return []byte(input), "", nil
	}

	var payload map[string]any
	decoder := json.NewDecoder(strings.NewReader(trimmed))
	decoder.UseNumber()
	if err := decoder.Decode(&payload); err != nil {
		return nil, "", fmt.Errorf("input starts with '{' but is not valid JSON: %w", err)
	}

	if sortKeys {
		body, err := wire.MarshalPayload(payload)
		if err != nil {
			return nil, "", err
		}
		return body, "keys reordered like marshalLegacyPayload · ", nil
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, "", err
	}
	return body, "JSON compacted before encryption · ", nil
}

// flatValues reads either a JSON object or a form body into flat strings.
func flatValues(input string) (map[string]string, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("input is empty")
	}
	values := map[string]string{}

	if strings.HasPrefix(trimmed, "{") {
		var raw map[string]any
		decoder := json.NewDecoder(strings.NewReader(trimmed))
		decoder.UseNumber()
		if err := decoder.Decode(&raw); err != nil {
			return nil, fmt.Errorf("input is not valid JSON: %w", err)
		}
		for key, value := range raw {
			values[key] = fmt.Sprint(value)
		}
		return values, nil
	}

	parsed, err := parseFormPreservingPlus(trimmed)
	if err != nil {
		return nil, err
	}
	return parsed, nil
}

// parseFormPreservingPlus splits a form body without letting '+' become a
// space — the sign is computed over the '+' form, so keeping it avoids a
// pointless round trip through the repair path.
func parseFormPreservingPlus(body string) (map[string]string, error) {
	values := map[string]string{}
	for _, pair := range strings.Split(body, "&") {
		if pair == "" {
			continue
		}
		key, value, found := strings.Cut(pair, "=")
		if !found {
			return nil, fmt.Errorf("malformed form segment %q", pair)
		}
		if unescaped, err := decodePercentOnly(value); err == nil {
			value = unescaped
		}
		values[strings.TrimSpace(key)] = value
	}
	if len(values) == 0 {
		return nil, errors.New("no key=value pairs found")
	}
	return values, nil
}

// decodePercentOnly undoes %XX escapes but leaves '+' alone.
func decodePercentOnly(value string) (string, error) {
	if !strings.Contains(value, "%") {
		return value, nil
	}
	return url.PathUnescape(value)
}

func plainPanels(plain []byte) []panel {
	panels := []panel{{Title: "Decrypted", Body: prettyJSON(plain), Lang: "json", Copy: true,
		Note: fmt.Sprintf("%d bytes", len(plain))}}
	if compact := string(plain); compact != prettyJSON(plain) {
		panels = append(panels, panel{Title: "Raw", Body: compact, Lang: "text", Copy: true})
	}
	return panels
}

// prettyJSON indents JSON payloads and passes anything else through.
func prettyJSON(raw []byte) string {
	trimmed := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return string(raw)
	}
	var value any
	decoder := json.NewDecoder(strings.NewReader(trimmed))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return string(raw)
	}
	out, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return string(raw)
	}
	return string(out)
}

func mustJSON(value any) string {
	out, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(out)
}

func decodeHexText(input string) ([]byte, bool) {
	if !isHexText(input) {
		return nil, false
	}
	raw, err := hex.DecodeString(strings.ToLower(input))
	if err != nil {
		return nil, false
	}
	return raw, true
}

func isHexText(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) < 32 || len(value)%2 != 0 {
		return false
	}
	for _, char := range value {
		isDigit := char >= '0' && char <= '9'
		isLower := char >= 'a' && char <= 'f'
		isUpper := char >= 'A' && char <= 'F'
		if !isDigit && !isLower && !isUpper {
			return false
		}
	}
	return true
}

func looksPrintable(value string) bool {
	if value == "" {
		return false
	}
	printable := 0
	for _, char := range value {
		if char == '\t' || char == '\n' || char == '\r' || char >= 0x20 {
			printable++
		}
	}
	return float64(printable)/float64(len([]rune(value))) > 0.9
}

func labelOf(preset *wire.Preset, keys wire.KeySet) string {
	if preset != nil {
		return preset.ID
	}
	if keys.Version != "" {
		return "custom/" + keys.Version
	}
	return "custom"
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func skewOr(value int64) int64 {
	if value <= 0 {
		return 300 // configs/config.yaml -> security.appRequest.maxSkewSeconds
	}
	return value
}
