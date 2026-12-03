package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const maxDependencyManifestSize = 1 << 20 // 1 MiB per manifest

// Dependency is one dependency declaration found in a supported manifest.
// Requirement contains the version constraint exactly as declared; it is not
// resolved to an installed or latest version.
type Dependency struct {
	Ecosystem   string `json:"ecosystem"`
	Name        string `json:"name"`
	Requirement string `json:"requirement"`
	Scope       string `json:"scope"`
	Manifest    string `json:"manifest"`
}

// DependencyReport inventories declarations from supported manifest files.
// It does not perform vulnerability checks or compare versions with registries.
type DependencyReport struct {
	Total     int          `json:"total"`
	Manifests []string     `json:"manifests"`
	Items     []Dependency `json:"items"`
	Warnings  []string     `json:"warnings,omitempty"`
}

var (
	pythonRequirementName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([A-Za-z0-9_,.-]+)\])?(.*)$`)
	pythonVersionSpec     = regexp.MustCompile(`^(?:(?:===|==|!=|~=|<=|>=|<|>)\s*[^,\s]+)(?:\s*,\s*(?:===|==|!=|~=|<=|>=|<|>)\s*[^,\s]+)*$`)
)

// isDependencyManifestPath recognizes supported manifest files at the
// repository root. Nested package manifests are deliberately left for a
// later workspace-aware implementation.
func isDependencyManifestPath(path string) bool {
	path = filepath.ToSlash(path)
	if strings.Contains(path, "/") {
		return false
	}
	if path == "go.mod" || path == "package.json" || path == "pyproject.toml" {
		return true
	}
	lower := strings.ToLower(path)
	return strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt")
}

func readLocalDependencyManifests(root string, paths []string) (map[string][]byte, []string) {
	contents := make(map[string][]byte)
	warnings := make([]string, 0)
	for _, path := range paths {
		if !isDependencyManifestPath(path) {
			continue
		}
		fullPath := filepath.Join(root, filepath.FromSlash(path))
		info, err := os.Lstat(fullPath)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: could not inspect manifest", path))
			continue
		}
		if !info.Mode().IsRegular() {
			warnings = append(warnings, fmt.Sprintf("%s: skipped because the manifest is not a regular file", path))
			continue
		}
		if info.Size() > maxDependencyManifestSize {
			warnings = append(warnings, fmt.Sprintf("%s: skipped because it exceeds the 1 MiB manifest limit", path))
			continue
		}
		data, err := os.ReadFile(fullPath)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: could not read manifest", path))
			continue
		}
		if len(data) > maxDependencyManifestSize {
			warnings = append(warnings, fmt.Sprintf("%s: skipped because it exceeds the 1 MiB manifest limit", path))
			continue
		}
		contents[path] = data
	}
	return contents, warnings
}

func analyzeDependencyContents(contents map[string][]byte) DependencyReport {
	report := DependencyReport{
		Manifests: make([]string, 0, len(contents)),
		Items:     make([]Dependency, 0),
		Warnings:  make([]string, 0),
	}

	manifests := make([]string, 0, len(contents))
	for path := range contents {
		manifests = append(manifests, filepath.ToSlash(path))
	}
	sort.Strings(manifests)

	for _, manifest := range manifests {
		data := contents[manifest]
		report.Manifests = append(report.Manifests, manifest)
		switch {
		case manifest == "go.mod":
			items, warnings := parseGoMod(manifest, data)
			report.Items = append(report.Items, items...)
			report.Warnings = append(report.Warnings, warnings...)
		case manifest == "package.json":
			items, warnings := parsePackageJSON(manifest, data)
			report.Items = append(report.Items, items...)
			report.Warnings = append(report.Warnings, warnings...)
		case manifest == "pyproject.toml":
			items, warnings := parsePyProject(manifest, data)
			report.Items = append(report.Items, items...)
			report.Warnings = append(report.Warnings, warnings...)
		case strings.HasPrefix(strings.ToLower(manifest), "requirements") && strings.HasSuffix(strings.ToLower(manifest), ".txt"):
			items, warnings := parseRequirementsFile(manifest, data)
			report.Items = append(report.Items, items...)
			report.Warnings = append(report.Warnings, warnings...)
		}
	}

	sort.Slice(report.Items, func(i, j int) bool {
		a, b := report.Items[i], report.Items[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Scope != b.Scope {
			return a.Scope < b.Scope
		}
		return a.Manifest < b.Manifest
	})
	sort.Strings(report.Warnings)
	report.Total = len(report.Items)
	return report
}

func parseGoMod(manifest string, data []byte) ([]Dependency, []string) {
	items := make([]Dependency, 0)
	warnings := make([]string, 0)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), maxDependencyManifestSize)
	inRequireBlock := false
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if inRequireBlock {
			if line == ")" {
				inRequireBlock = false
				continue
			}
			item, ok := parseGoRequireLine(manifest, line, "direct")
			if ok {
				items = append(items, item)
			} else {
				warnings = append(warnings, fmt.Sprintf("%s:%d: skipped an unsupported require declaration", manifest, lineNumber))
			}
			continue
		}
		if !strings.HasPrefix(line, "require ") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "require "))
		if strings.HasPrefix(rest, "(") {
			inRequireBlock = true
			continue
		}
		item, ok := parseGoRequireLine(manifest, rest, "direct")
		if ok {
			items = append(items, item)
		} else {
			warnings = append(warnings, fmt.Sprintf("%s:%d: skipped an unsupported require declaration", manifest, lineNumber))
		}
	}
	if err := scanner.Err(); err != nil {
		warnings = append(warnings, fmt.Sprintf("%s: could not read all lines", manifest))
	}
	if inRequireBlock {
		warnings = append(warnings, fmt.Sprintf("%s: unterminated require block", manifest))
	}
	return items, warnings
}

func parseGoRequireLine(manifest, line, defaultScope string) (Dependency, bool) {
	comment := ""
	if index := strings.Index(line, "//"); index >= 0 {
		comment = line[index+2:]
		line = line[:index]
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) != 2 {
		return Dependency{}, false
	}
	modulePath, ok := unquoteGoModField(fields[0])
	if !ok {
		return Dependency{}, false
	}
	version, ok := unquoteGoModField(fields[1])
	if !ok {
		return Dependency{}, false
	}
	scope := defaultScope
	if strings.Contains(comment, "indirect") {
		scope = "indirect"
	}
	return Dependency{
		Ecosystem:   "go",
		Name:        modulePath,
		Requirement: version,
		Scope:       scope,
		Manifest:    manifest,
	}, true
}

func unquoteGoModField(value string) (string, bool) {
	if strings.HasPrefix(value, "\"") || strings.HasPrefix(value, "`") {
		unquoted, err := strconv.Unquote(value)
		return unquoted, err == nil
	}
	return value, true
}

func parsePackageJSON(manifest string, data []byte) ([]Dependency, []string) {
	var packageFile struct {
		Dependencies         map[string]json.RawMessage `json:"dependencies"`
		DevDependencies      map[string]json.RawMessage `json:"devDependencies"`
		OptionalDependencies map[string]json.RawMessage `json:"optionalDependencies"`
		PeerDependencies     map[string]json.RawMessage `json:"peerDependencies"`
	}
	if err := json.Unmarshal(data, &packageFile); err != nil {
		return nil, []string{fmt.Sprintf("%s: invalid JSON; dependency declarations were skipped", manifest)}
	}

	items := make([]Dependency, 0)
	warnings := make([]string, 0)
	groups := []struct {
		scope string
		items map[string]json.RawMessage
	}{
		{scope: "production", items: packageFile.Dependencies},
		{scope: "development", items: packageFile.DevDependencies},
		{scope: "optional", items: packageFile.OptionalDependencies},
		{scope: "peer", items: packageFile.PeerDependencies},
	}
	for _, group := range groups {
		names := make([]string, 0, len(group.items))
		for name := range group.items {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			var requirement string
			if err := json.Unmarshal(group.items[name], &requirement); err != nil {
				warnings = append(warnings, fmt.Sprintf("%s: skipped non-string %s dependency %q", manifest, group.scope, name))
				continue
			}
			if isPotentialURLDependency(requirement) {
				warnings = append(warnings, fmt.Sprintf("%s: skipped URL-based %s dependency %q to avoid exposing credentials", manifest, group.scope, name))
				continue
			}
			items = append(items, Dependency{
				Ecosystem:   "npm",
				Name:        name,
				Requirement: requirement,
				Scope:       group.scope,
				Manifest:    manifest,
			})
		}
	}
	return items, warnings
}

func isPotentialURLDependency(requirement string) bool {
	lower := strings.ToLower(strings.TrimSpace(requirement))
	return strings.Contains(lower, "://") || strings.HasPrefix(lower, "git+") ||
		strings.HasPrefix(lower, "github:") || strings.HasPrefix(lower, "gitlab:") ||
		strings.HasPrefix(lower, "bitbucket:")
}

func parseRequirementsFile(manifest string, data []byte) ([]Dependency, []string) {
	scope := "production"
	lower := strings.ToLower(manifest)
	if strings.Contains(lower, "dev") {
		scope = "development"
	} else if strings.Contains(lower, "test") {
		scope = "test"
	} else if lower != "requirements.txt" {
		scope = "additional"
	}

	items := make([]Dependency, 0)
	warnings := make([]string, 0)
	lines := strings.Split(string(data), "\n")
	for index := 0; index < len(lines); index++ {
		lineNumber := index + 1
		line := strings.TrimSpace(lines[index])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for strings.HasSuffix(line, "\\") && index+1 < len(lines) {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\\")) + " "
			index++
			line += strings.TrimSpace(lines[index])
		}
		line = stripPipInlineComment(line)
		if line == "" || strings.HasPrefix(line, "--hash=") {
			continue
		}
		if strings.HasPrefix(line, "-") {
			if !strings.HasPrefix(line, "--hash=") {
				warnings = append(warnings, fmt.Sprintf("%s:%d: skipped pip option or included requirements file", manifest, lineNumber))
			}
			continue
		}
		if hashIndex := strings.Index(line, " --hash="); hashIndex >= 0 {
			line = strings.TrimSpace(line[:hashIndex])
		}
		item, ok := parsePythonRequirement(manifest, line, scope)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("%s:%d: skipped unsupported Python requirement syntax", manifest, lineNumber))
			continue
		}
		items = append(items, item)
	}
	return items, warnings
}

func stripPipInlineComment(line string) string {
	if index := strings.Index(line, " #"); index >= 0 {
		return strings.TrimSpace(line[:index])
	}
	return strings.TrimSpace(line)
}

func parsePyProject(manifest string, data []byte) ([]Dependency, []string) {
	lines := strings.Split(string(data), "\n")
	section := ""
	items := make([]Dependency, 0)
	warnings := make([]string, 0)
	for index := 0; index < len(lines); index++ {
		lineNumber := index + 1
		line := strings.TrimSpace(stripTOMLComment(lines[index]))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && !strings.HasPrefix(line, "[[") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section != "project" && section != "project.optional-dependencies" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(strings.Trim(key, "\"'"))
		if section == "project" && key != "dependencies" {
			continue
		}
		rawValue := strings.TrimSpace(value)
		for !tomlArrayIsComplete(rawValue) && index+1 < len(lines) {
			index++
			rawValue += "\n" + strings.TrimSpace(stripTOMLComment(lines[index]))
		}
		values, err := parseTOMLStringArray(rawValue)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s:%d: skipped unsupported dependency array in [project] metadata", manifest, lineNumber))
			continue
		}
		scope := "production"
		if section == "project.optional-dependencies" {
			scope = "optional:" + key
		}
		for _, requirement := range values {
			item, ok := parsePythonRequirement(manifest, requirement, scope)
			if !ok {
				warnings = append(warnings, fmt.Sprintf("%s:%d: skipped unsupported PEP 508 dependency declaration", manifest, lineNumber))
				continue
			}
			items = append(items, item)
		}
	}
	return items, warnings
}

func parsePythonRequirement(manifest, raw, scope string) (Dependency, bool) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return Dependency{}, false
	}
	// Environment markers affect installation selection, not the declared
	// version requirement. Keep the version constraint without the marker.
	if marker := strings.Index(value, ";"); marker >= 0 {
		value = strings.TrimSpace(value[:marker])
	}
	match := pythonRequirementName.FindStringSubmatch(value)
	if len(match) != 4 {
		return Dependency{}, false
	}
	name := match[1]
	rest := strings.TrimSpace(match[3])
	if strings.HasPrefix(rest, "@") {
		// Direct references can contain credentials or private URLs. Do not
		// copy them into reports; add support only with explicit redaction.
		return Dependency{}, false
	}
	requirement := "(unconstrained)"
	if rest != "" {
		if !pythonVersionSpec.MatchString(rest) {
			return Dependency{}, false
		}
		requirement = rest
	}
	return Dependency{
		Ecosystem:   "python",
		Name:        name,
		Requirement: requirement,
		Scope:       scope,
		Manifest:    manifest,
	}, true
}

func stripTOMLComment(line string) string {
	var quote rune
	escaped := false
	for index, r := range line {
		if quote != 0 {
			if quote == '"' && escaped {
				escaped = false
				continue
			}
			if quote == '"' && r == '\\' {
				escaped = true
				continue
			}
			if r == quote {
				quote = 0
			}
			continue
		}
		if r == '"' || r == '\'' {
			quote = r
			continue
		}
		if r == '#' {
			return line[:index]
		}
	}
	return line
}

func tomlArrayIsComplete(value string) bool {
	var quote rune
	depth := 0
	escaped := false
	for _, r := range value {
		if quote != 0 {
			if quote == '"' && escaped {
				escaped = false
				continue
			}
			if quote == '"' && r == '\\' {
				escaped = true
				continue
			}
			if r == quote {
				quote = 0
			}
			continue
		}
		if r == '"' || r == '\'' {
			quote = r
			continue
		}
		if r == '[' {
			depth++
		}
		if r == ']' {
			depth--
			if depth == 0 {
				return true
			}
		}
	}
	return false
}

func parseTOMLStringArray(value string) ([]string, error) {
	value = strings.TrimSpace(value)
	if len(value) < 2 || value[0] != '[' || !tomlArrayIsComplete(value) {
		return nil, fmt.Errorf("expected a complete TOML array")
	}
	items := make([]string, 0)
	for index := 1; index < len(value); {
		for index < len(value) && (value[index] == ' ' || value[index] == '\t' || value[index] == '\r' || value[index] == '\n' || value[index] == ',') {
			index++
		}
		if index >= len(value) {
			return nil, fmt.Errorf("unterminated TOML array")
		}
		if value[index] == ']' {
			return items, nil
		}
		quote := value[index]
		if quote != '"' && quote != '\'' {
			return nil, fmt.Errorf("dependency array contains a non-string item")
		}
		start := index
		index++
		for index < len(value) {
			if quote == '"' && value[index] == '\\' {
				index += 2
				continue
			}
			if value[index] == quote {
				index++
				break
			}
			index++
		}
		if index > len(value) || value[index-1] != quote {
			return nil, fmt.Errorf("unterminated TOML string")
		}
		token := value[start:index]
		var item string
		var err error
		if quote == '"' {
			item, err = strconv.Unquote(token)
		} else {
			item = token[1 : len(token)-1]
		}
		if err != nil {
			return nil, fmt.Errorf("invalid TOML string")
		}
		items = append(items, item)
		for index < len(value) && (value[index] == ' ' || value[index] == '\t' || value[index] == '\r' || value[index] == '\n') {
			index++
		}
		if index < len(value) && value[index] != ',' && value[index] != ']' {
			return nil, fmt.Errorf("expected comma between TOML array items")
		}
	}
	return nil, fmt.Errorf("unterminated TOML array")
}
