package wire

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// AES-128-CBC + PKCS#7 + base64 — the app API transport cipher.
// Mirrors security.EncryptLegacyPWAChunksBase64 / DecryptLegacyPWAString and
// the Dart `Encrypter(AES(key, mode: AESMode.cbc))` calls.
// ---------------------------------------------------------------------------

func newCBCBlock(keys KeySet) (cipher.Block, error) {
	if len(keys.Key) != aes.BlockSize || len(keys.IV) != aes.BlockSize {
		return nil, fmt.Errorf("key and iv must be 16 bytes (got key=%d iv=%d)", len(keys.Key), len(keys.IV))
	}
	return aes.NewCipher([]byte(keys.Key))
}

// EncryptCBCBase64 pads with PKCS#7 and returns standard base64, exactly like
// the backend writes `data` and the client builds its request body.
func EncryptCBCBase64(plain []byte, keys KeySet) (string, error) {
	block, err := newCBCBlock(keys)
	if err != nil {
		return "", err
	}
	body := pkcs7Pad(plain, block.BlockSize())
	cipher.NewCBCEncrypter(block, []byte(keys.IV)).CryptBlocks(body, body)
	return base64.StdEncoding.EncodeToString(body), nil
}

// DecryptCBCBase64 reverses EncryptCBCBase64.
//
// The ' ' -> '+' rewrite before TrimSpace is load-bearing, not cosmetic: the
// client posts the base64 `data` unescaped inside a form-urlencoded body, so
// url.ParseQuery turns every bare '+' into a space. Trimming first would eat a
// leading/trailing '+' that had become a space and silently corrupt the text.
func DecryptCBCBase64(cipherText string, keys KeySet) ([]byte, error) {
	block, err := newCBCBlock(keys)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(NormalizeCipherText(cipherText))
	if err != nil {
		return nil, fmt.Errorf("base64 decode failed: %w", err)
	}
	if len(raw) == 0 || len(raw)%block.BlockSize() != 0 {
		return nil, errors.New("cipher text length is not a multiple of the 16-byte block size")
	}
	out := make([]byte, len(raw))
	cipher.NewCBCDecrypter(block, []byte(keys.IV)).CryptBlocks(out, raw)
	return pkcs7Unpad(out, block.BlockSize())
}

// NormalizeCipherText undoes the two things that mangle a captured base64
// blob: form decoding ('+' -> ' ') and paste-time line wrapping.
func NormalizeCipherText(value string) string {
	replacer := strings.NewReplacer("\r", "", "\n", "", "\t", "")
	return strings.TrimSpace(strings.ReplaceAll(replacer.Replace(value), " ", "+"))
}

func pkcs7Pad(value []byte, blockSize int) []byte {
	padding := blockSize - len(value)%blockSize
	out := make([]byte, len(value)+padding)
	copy(out, value)
	for i := len(value); i < len(out); i++ {
		out[i] = byte(padding)
	}
	return out
}

func pkcs7Unpad(value []byte, blockSize int) ([]byte, error) {
	if blockSize <= 0 || len(value) == 0 || len(value)%blockSize != 0 {
		return nil, errors.New("pkcs7 padding is invalid")
	}
	padding := int(value[len(value)-1])
	if padding == 0 || padding > blockSize || padding > len(value) {
		return nil, errors.New("pkcs7 padding is invalid (wrong key or iv?)")
	}
	for _, current := range value[len(value)-padding:] {
		if int(current) != padding {
			return nil, errors.New("pkcs7 padding is invalid (wrong key or iv?)")
		}
	}
	return value[:len(value)-padding], nil
}

// ---------------------------------------------------------------------------
// Signatures — md5(hex(sha256(payload + secret))), the PHP LibCrypt recipe.
// ---------------------------------------------------------------------------

// Sha256ThenMD5 is the shared tail of every signature in this project.
func Sha256ThenMD5(text string) string {
	sha := sha256.Sum256([]byte(text))
	sum := md5.Sum([]byte(hex.EncodeToString(sha[:])))
	return hex.EncodeToString(sum[:])
}

// SignBase returns the exact string that gets hashed, so the UI can show it.
// Keys are sorted, "sign" is skipped, and `data` gets its spaces restored to
// '+' — matching security.MakeLegacyPWASign and CryptoUtil.makeSign.
func SignBase(values map[string]string, signKey string) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		if key == "sign" {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		value := values[key]
		if key == "data" {
			value = strings.ReplaceAll(value, " ", "+")
		}
		parts = append(parts, key+"="+value)
	}
	return strings.Join(parts, "&") + signKey
}

// MakeLegacySign signs a request envelope (_ver / data / timestamp).
func MakeLegacySign(values map[string]string, signKey string) string {
	if len(values) == 0 {
		return ""
	}
	return Sha256ThenMD5(SignBase(values, signKey))
}

// ResponseSignBase is the fixed-layout string the backend hashes for replies.
// security.MakeLegacyPWAResponseSign hardcodes the field order rather than
// sorting, but the result is identical to sorting {data, errcode, timestamp}.
func ResponseSignBase(encrypted string, timestamp int64, signKey string) string {
	return "data=" + encrypted +
		"&errcode=0&timestamp=" + strconv.FormatInt(timestamp, 10) + signKey
}

// MakeResponseSign signs a backend reply envelope.
func MakeResponseSign(encrypted string, timestamp int64, signKey string) string {
	return Sha256ThenMD5(ResponseSignBase(encrypted, timestamp, signKey))
}

// MakeReportSign mirrors CryptoUtil.getReportSign (client / data / timestamp).
func MakeReportSign(client, data string, timestamp int64, signKey string) string {
	return Sha256ThenMD5("client=" + client + "&data=" + data +
		"&timestamp=" + strconv.FormatInt(timestamp, 10) + signKey)
}

// ---------------------------------------------------------------------------
// LibCrypt AES-256-CFB — used by server-to-server APIs (union callbacks,
// play-url tokens, the lsj provider). Mirrors security.EncryptRaw/DecryptRaw:
// an OpenSSL EVP_BytesToKey(md5) derived key with the random IV prefixed to
// the cipher text.
// ---------------------------------------------------------------------------

func newCFBBlock(cryptKey string) (cipher.Block, error) {
	key, _ := evpBytesToKey([]byte(cryptKey), 32, 16)
	return aes.NewCipher(key)
}

// EncryptCFB returns iv || ciphertext.
func EncryptCFB(plain []byte, cryptKey string) ([]byte, error) {
	block, err := newCFBBlock(cryptKey)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, block.BlockSize())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	out := make([]byte, len(iv)+len(plain))
	copy(out, iv)
	cipher.NewCFBEncrypter(block, iv).XORKeyStream(out[len(iv):], plain)
	return out, nil
}

// DecryptCFB consumes iv || ciphertext.
func DecryptCFB(raw []byte, cryptKey string) ([]byte, error) {
	block, err := newCFBBlock(cryptKey)
	if err != nil {
		return nil, err
	}
	if len(raw) < block.BlockSize() {
		return nil, errors.New("cipher text is shorter than the 16-byte iv prefix")
	}
	iv, body := raw[:block.BlockSize()], raw[block.BlockSize():]
	out := make([]byte, len(body))
	cipher.NewCFBDecrypter(block, iv).XORKeyStream(out, body)
	return out, nil
}

// EncryptCFBHex is security.EncryptHex — uppercase hex output.
func EncryptCFBHex(plain, cryptKey string) (string, error) {
	out, err := EncryptCFB([]byte(plain), cryptKey)
	if err != nil {
		return "", err
	}
	return strings.ToUpper(hex.EncodeToString(out)), nil
}

// DecryptCFBHex is security.DecryptHex. Callers upstream also rewrite ' ' to
// '+' first for form-mangled payloads; hex has no '+', so it is a no-op here.
func DecryptCFBHex(cipherText, cryptKey string) (string, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(strings.ReplaceAll(cipherText, " ", "")))
	if err != nil {
		return "", fmt.Errorf("hex decode failed: %w", err)
	}
	plain, err := DecryptCFB(raw, cryptKey)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// EncryptCFBBase64 is security.EncryptBase64 (minus the json.Marshal step,
// which the caller does so arbitrary text can be encrypted too).
func EncryptCFBBase64(plain, cryptKey string) (string, error) {
	out, err := EncryptCFB([]byte(plain), cryptKey)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(out), nil
}

// DecryptCFBBase64 is security.DecryptBase64.
func DecryptCFBBase64(cipherText, cryptKey string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(NormalizeCipherText(cipherText))
	if err != nil {
		return "", fmt.Errorf("base64 decode failed: %w", err)
	}
	plain, err := DecryptCFB(raw, cryptKey)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// evpBytesToKey is OpenSSL's legacy md5 key derivation, kept for parity with
// the PHP implementation the Go backend replaced.
func evpBytesToKey(password []byte, keyLen, ivLen int) ([]byte, []byte) {
	total := keyLen + ivLen
	buffer := make([]byte, 0, total+md5.Size)
	var previous []byte

	for len(buffer) < total {
		hash := md5.New()
		if len(previous) > 0 {
			_, _ = hash.Write(previous)
		}
		_, _ = hash.Write(password)
		previous = hash.Sum(nil)
		buffer = append(buffer, previous...)
	}
	return buffer[:keyLen], buffer[keyLen:total]
}

// ---------------------------------------------------------------------------
// AES-256-GCM, base64 without padding — the remote report channel.
// Mirrors security.EncryptAESGCMBase64NoPadding / DecryptAESGCMBase64NoPadding.
// ---------------------------------------------------------------------------

func newGCM(keyBase64 string) (cipher.AEAD, error) {
	key, err := decodeBase64Loose(keyBase64)
	if err != nil {
		return nil, fmt.Errorf("key must be base64: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("aes-gcm key must decode to 32 bytes (got %d)", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EncryptGCM returns base64(nonce || sealed) with no '=' padding.
func EncryptGCM(plain []byte, keyBase64 string) (string, error) {
	gcm, err := newGCM(keyBase64)
	if err != nil {
		return "", err
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(gcm.Seal(iv, iv, plain, nil)), nil
}

// DecryptGCM reverses EncryptGCM.
func DecryptGCM(cipherText, keyBase64 string) ([]byte, error) {
	gcm, err := newGCM(keyBase64)
	if err != nil {
		return nil, err
	}
	raw, err := decodeBase64Loose(NormalizeCipherText(cipherText))
	if err != nil {
		return nil, fmt.Errorf("base64 decode failed: %w", err)
	}
	if len(raw) < gcm.NonceSize()+gcm.Overhead()+1 {
		return nil, errors.New("cipher text is too short")
	}
	return gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
}

func decodeBase64Loose(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, errors.New("value is empty")
	}
	if raw, err := base64.RawStdEncoding.DecodeString(value); err == nil {
		return raw, nil
	}
	return base64.StdEncoding.DecodeString(value)
}
