package wire

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Catalog is the set of wire profiles discovered in a project checkout.
type Catalog struct {
	ProjectDir string   `json:"projectDir"`
	Sources    []string `json:"sources"`
	Warnings   []string `json:"warnings"`
	App        []Preset `json:"app"`
	Media      []Preset `json:"media"`
}

// All returns every profile auto-detect should try, app profiles first.
func (c *Catalog) All() []Preset {
	out := make([]Preset, 0, len(c.App)+len(c.Media))
	out = append(out, c.App...)
	out = append(out, c.Media...)
	return out
}

// ByID resolves a profile id to its preset.
func (c *Catalog) ByID(id string) (Preset, bool) {
	for _, preset := range c.All() {
		if preset.ID == id {
			return preset, true
		}
	}
	return Preset{}, false
}

const (
	configRelPath = "configs/config.yaml"
	dartRelPath   = "frontend/mobile/lib/http/core/crypto_util.dart"
	stongRelPath  = "frontend/mobile/lib/core/stong/stong_wire_config.dart"
)

// FindProjectDir walks up from start looking for a directory that carries the
// marker files of the xn_nanyou checkout, then probes a few common siblings.
func FindProjectDir(start string) string {
	if start != "" {
		if dir := searchUpwards(start); dir != "" {
			return dir
		}
	}
	cwd, err := os.Getwd()
	if err == nil {
		if dir := searchUpwards(cwd); dir != "" {
			return dir
		}
		for _, candidate := range []string{
			filepath.Join(cwd, "xn_nanyou"),
			filepath.Join(cwd, "master", "xn_nanyou"),
			filepath.Join(cwd, "..", "master", "xn_nanyou"),
			filepath.Join(cwd, "..", "xn_nanyou"),
		} {
			if isProjectDir(candidate) {
				abs, _ := filepath.Abs(candidate)
				return abs
			}
		}
	}
	return ""
}

func searchUpwards(start string) string {
	dir, err := filepath.Abs(start)
	if err != nil {
		return ""
	}
	for {
		if isProjectDir(dir) {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func isProjectDir(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, configRelPath)); err != nil {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, "package", "security", "crypt.go"))
	return err == nil
}

// LoadCatalog reads every wire profile it can find in projectDir. A missing or
// unreadable project is not fatal: the UI still works with hand-entered keys.
func LoadCatalog(projectDir string) *Catalog {
	catalog := &Catalog{ProjectDir: projectDir}
	if projectDir == "" {
		catalog.Warnings = append(catalog.Warnings,
			"project checkout not found — enter key/iv manually, or start with -project <path to xn_nanyou>")
		return catalog
	}

	catalog.App = append(catalog.App, loadConfigVersions(projectDir, catalog)...)
	if len(catalog.App) == 0 {
		catalog.App = append(catalog.App, loadStongVersions(projectDir, catalog)...)
	}
	catalog.Media = append(catalog.Media, loadDartMediaKeys(projectDir, catalog)...)
	return catalog
}

var (
	versionHeadRe  = regexp.MustCompile(`^\s{6}([A-Za-z0-9_]+):\s*$`)
	versionFieldRe = regexp.MustCompile(`^\s{8}(key|iv|sign):\s*'?"?([^'"\r\n]*?)'?"?\s*$`)
	dartKeyRe      = regexp.MustCompile(`(?m)^final\s+(\w+)\s*=\s*(?:Key|IV)\.fromUtf8\(\s*["']([^"']+)["']\s*\)`)
	stongFieldRe   = regexp.MustCompile(`version:\s*'([^']+)',\s*key:\s*'([^']+)',\s*iv:\s*'([^']+)',`)
)

// loadConfigVersions parses security.appRequest.versions out of config.yaml.
// A tiny indentation-scoped scan beats pulling in a YAML dependency for three
// fixed-shape blocks, and it keeps this program stdlib-only.
func loadConfigVersions(projectDir string, catalog *Catalog) []Preset {
	path := filepath.Join(projectDir, configRelPath)
	raw, err := os.ReadFile(path)
	if err != nil {
		catalog.Warnings = append(catalog.Warnings, "cannot read "+configRelPath+": "+err.Error())
		return nil
	}

	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	inVersions := false
	current := ""
	found := map[string]*KeySet{}

	for _, line := range lines {
		if strings.TrimSpace(line) == "versions:" && strings.HasPrefix(line, "    ") {
			inVersions = true
			continue
		}
		if !inVersions {
			continue
		}
		// Any line indented shallower than the version keys ends the block.
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(line, "      ") {
			break
		}
		if match := versionHeadRe.FindStringSubmatch(line); match != nil {
			current = match[1]
			found[current] = &KeySet{Version: current}
			continue
		}
		if current == "" {
			continue
		}
		if match := versionFieldRe.FindStringSubmatch(line); match != nil {
			switch match[1] {
			case "key":
				found[current].Key = match[2]
			case "iv":
				found[current].IV = match[2]
			case "sign":
				found[current].Sign = match[2]
			}
		}
	}

	names := make([]string, 0, len(found))
	for name := range found {
		names = append(names, name)
	}
	// Newest version first: the native app default is what people debug most.
	sort.Sort(sort.Reverse(sort.StringSlice(names)))

	presets := make([]Preset, 0, len(names))
	for _, name := range names {
		keySet := *found[name]
		if keySet.Sign == "" {
			keySet.Sign = keySet.Key
		}
		if !keySet.Valid() {
			catalog.Warnings = append(catalog.Warnings,
				"config version "+name+" has a key/iv that is not 16 bytes — skipped")
			continue
		}
		presets = append(presets, Preset{
			ID:     name,
			Label:  name + " · " + clientForVersion(name),
			Group:  "backend config",
			Note:   "security.appRequest.versions." + name,
			Source: configRelPath,
			KeySet: keySet,
		})
	}
	if len(presets) > 0 {
		catalog.Sources = append(catalog.Sources, configRelPath)
	}
	return presets
}

// loadStongVersions is the client-side fallback when config.yaml is missing:
// StongWireConfig hardcodes the same three profiles.
func loadStongVersions(projectDir string, catalog *Catalog) []Preset {
	path := filepath.Join(projectDir, stongRelPath)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	matches := stongFieldRe.FindAllStringSubmatch(string(raw), -1)
	presets := make([]Preset, 0, len(matches))
	for index := len(matches) - 1; index >= 0; index-- {
		match := matches[index]
		keySet := KeySet{Version: match[1], Key: match[2], IV: match[3], Sign: match[2]}
		if !keySet.Valid() {
			continue
		}
		presets = append(presets, Preset{
			ID:     keySet.Version,
			Label:  keySet.Version + " · " + clientForVersion(keySet.Version),
			Group:  "client config",
			Note:   "StongWireConfig." + keySet.Version,
			Source: stongRelPath,
			KeySet: keySet,
		})
	}
	if len(presets) > 0 {
		catalog.Sources = append(catalog.Sources, stongRelPath)
	}
	return presets
}

// loadDartMediaKeys picks up the top-level `final xKey = Key.fromUtf8(...)`
// pairs in crypto_util.dart (media / org / orgW).
func loadDartMediaKeys(projectDir string, catalog *Catalog) []Preset {
	path := filepath.Join(projectDir, dartRelPath)
	raw, err := os.ReadFile(path)
	if err != nil {
		catalog.Warnings = append(catalog.Warnings, "cannot read "+dartRelPath+": "+err.Error())
		return nil
	}

	values := map[string]string{}
	for _, match := range dartKeyRe.FindAllStringSubmatch(string(raw), -1) {
		values[match[1]] = match[2]
	}

	pairs := []struct{ id, keyVar, ivVar, label, note string }{
		{"media", "mediaKey", "mediaIv", "media · image / novel / m3u8", "CryptoUtil.decryptImage / decryptNovel / decryptM3U8"},
		{"org", "orgKey", "orgIv", "secret · native", "CryptoUtil.decryptSecret (native branch)"},
		{"orgw", "orgWKey", "orgWIv", "secret · web", "CryptoUtil.decryptSecret (kIsWeb branch)"},
	}

	presets := make([]Preset, 0, len(pairs))
	for _, pair := range pairs {
		key, iv := values[pair.keyVar], values[pair.ivVar]
		keySet := KeySet{Version: pair.id, Key: key, IV: iv, Sign: key}
		if !keySet.Valid() {
			continue
		}
		presets = append(presets, Preset{
			ID:     pair.id,
			Label:  pair.label,
			Group:  "media payload",
			Note:   pair.note,
			Source: dartRelPath,
			KeySet: keySet,
		})
	}
	if len(presets) > 0 {
		catalog.Sources = append(catalog.Sources, dartRelPath)
	}
	return presets
}

func clientForVersion(version string) string {
	switch version {
	case "v2":
		return "native app"
	case "v1":
		return "web / PWA"
	case "v0":
		return "legacy fallback"
	default:
		return "custom"
	}
}
