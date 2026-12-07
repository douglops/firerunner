package diff

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/douglops/firerunner/internal/model"
)

// Spec is a resolved --base or --head value.
type Spec struct {
	// Kind is "path", "rev", or "revpath".
	Kind string
	Rev  string
	Path string
	Raw  string
}

// Material is a directory tree the loader can read.
type Material struct {
	Kind    string
	Label   string
	Paths   []string
	Root    string
	Cleanup func()
}

// Relativize rewrites positions that point inside root to repository-relative
// paths, so a git export does not leave temp directories in SARIF.
func Relativize(root string, rulesets []*model.Ruleset, suites []*model.TestSuite) {
	if root == "" {
		return
	}
	fix := func(file string) string {
		if file == "" {
			return ""
		}
		rel, err := filepath.Rel(root, file)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return file
		}
		return filepath.ToSlash(rel)
	}
	fixPos := func(p *model.Position) {
		if p != nil {
			p.File = fix(p.File)
		}
	}
	for _, rs := range rulesets {
		if rs == nil {
			continue
		}
		fixPos(&rs.Pos)
		fixPos(&rs.Metadata.Pos)
		fixPos(&rs.Spec.Pos)
		fixPos(&rs.Spec.Zone.Pos)
		for i := range rs.Spec.Phases {
			ph := &rs.Spec.Phases[i]
			fixPos(&ph.Pos)
			for j := range ph.Entrypoints {
				ep := &ph.Entrypoints[j]
				fixPos(&ep.Pos)
				for k := range ep.Rules {
					fixRule(&ep.Rules[k], fix, fixPos)
				}
			}
		}
		for i := range rs.Spec.CustomRulesets {
			cr := &rs.Spec.CustomRulesets[i]
			fixPos(&cr.Pos)
			for k := range cr.Rules {
				fixRule(&cr.Rules[k], fix, fixPos)
			}
		}
	}
	for _, suite := range suites {
		if suite == nil {
			continue
		}
		fixPos(&suite.Pos)
		fixPos(&suite.Metadata.Pos)
		fixPos(&suite.Spec.Pos)
		for i := range suite.Spec.Cases {
			cs := &suite.Spec.Cases[i]
			fixPos(&cs.Pos)
			if cs.Request != nil {
				fixPos(&cs.Request.Pos)
			}
			if cs.Expect != nil {
				fixPos(&cs.Expect.Pos)
			}
			for j := range cs.Sequence {
				fixPos(&cs.Sequence[j].Pos)
				fixPos(&cs.Sequence[j].Request.Pos)
				fixPos(&cs.Sequence[j].Expect.Pos)
			}
		}
	}
}

func fixRule(rule *model.Rule, fix func(string) string, fixPos func(*model.Position)) {
	fixPos(&rule.Pos)
	rule.Source.File = fix(rule.Source.File)
	fixPos(&rule.Source.Pos)
}

// GitRoot returns the repository that contains dir.
func GitRoot(dir string) (string, error) {
	if dir == "" {
		dir = "."
	}
	out, err := gitOutput(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("not a git repository")
	}
	return strings.TrimSpace(string(out)), nil
}

// Classify resolves spec against the filesystem and, when repo is a git
// checkout, against revisions in that checkout. A path that exists is a
// path even when a revision has the same name.
func Classify(repo, spec string) (Spec, error) {
	raw := spec
	if strings.TrimSpace(spec) == "" {
		return Spec{}, fmt.Errorf("base and head are required")
	}
	info, err := os.Stat(spec)
	if err == nil && (info.IsDir() || info.Mode().IsRegular()) {
		return Spec{Kind: "path", Path: spec, Raw: raw}, nil
	}
	if err != nil && !os.IsNotExist(err) {
		return Spec{}, err
	}
	if repo != "" {
		if i := strings.Index(spec, ":"); i > 0 {
			rev, path := spec[:i], spec[i+1:]
			if revExists(repo, rev) {
				return Spec{Kind: "revpath", Rev: rev, Path: path, Raw: raw}, nil
			}
		}
		if revExists(repo, spec) {
			return Spec{Kind: "rev", Rev: spec, Raw: raw}, nil
		}
	}
	return Spec{}, fmt.Errorf("%s: not a path or a git revision", spec)
}

// Open materializes spec. revPaths are repository paths read from a bare
// revision. A filesystem path or revision:path ignores revPaths.
func Open(repo, spec string, revPaths []string) (Material, error) {
	parsed, err := Classify(repo, spec)
	if err != nil {
		return Material{}, err
	}
	switch parsed.Kind {
	case "path":
		return Material{Kind: "path", Label: spec, Paths: []string{parsed.Path}, Cleanup: func() {}}, nil
	case "revpath":
		return exportRev(repo, parsed.Rev, []string{parsed.Path}, spec)
	case "rev":
		if len(revPaths) == 0 {
			return Material{}, fmt.Errorf("revision %s needs a path, for example %s:examples", spec, spec)
		}
		return exportRev(repo, parsed.Rev, revPaths, spec)
	default:
		return Material{}, fmt.Errorf("%s: not a path or a git revision", spec)
	}
}

func exportRev(repo, rev string, rels []string, label string) (Material, error) {
	dest, err := os.MkdirTemp("", "firerunner-diff-")
	if err != nil {
		return Material{}, err
	}
	cleanup := func() { _ = os.RemoveAll(dest) }
	var paths []string
	for _, rel := range rels {
		clean, err := cleanRel(rel)
		if err != nil {
			cleanup()
			return Material{}, err
		}
		if err := export(repo, rev, clean, dest); err != nil {
			cleanup()
			return Material{}, err
		}
		paths = append(paths, filepath.Join(dest, filepath.FromSlash(clean)))
	}
	return Material{Kind: "git", Label: label, Paths: paths, Root: dest, Cleanup: cleanup}, nil
}

func export(repo, rev, rel, dest string) error {
	err := exportShow(repo, rev, rel, dest)
	if err == nil {
		return nil
	}
	if _, missing := err.(*missingPath); missing {
		return err
	}
	if err2 := exportWorktree(repo, rev, rel, dest); err2 != nil {
		return err
	}
	return nil
}

type missingPath struct{ msg string }

func (e *missingPath) Error() string { return e.msg }

func exportShow(repo, rev, rel, dest string) error {
	out, err := gitOutput(repo, "ls-tree", "-r", "--name-only", rev, "--", rel)
	if err != nil {
		return err
	}
	var files []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !configFile(line) {
			continue
		}
		files = append(files, line)
	}
	if len(files) == 0 {
		return &missingPath{msg: fmt.Sprintf("path %q is not in %s or has no YAML or Terraform files", rel, rev)}
	}
	for _, file := range files {
		body, err := gitOutput(repo, "show", rev+":"+file)
		if err != nil {
			return err
		}
		target := filepath.Join(dest, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(target, body, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func exportWorktree(repo, rev, rel, dest string) error {
	wt, err := os.MkdirTemp("", "firerunner-diff-wt-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(wt) }()
	if _, err := gitOutput(repo, "worktree", "add", "--detach", "--quiet", wt, rev); err != nil {
		return err
	}
	defer func() { _, _ = gitOutput(repo, "worktree", "remove", "--force", wt) }()
	src := filepath.Join(wt, filepath.FromSlash(rel))
	return copyConfig(src, dest, rel)
}

func copyConfig(src, dest, rel string) error {
	info, err := os.Stat(src)
	if err != nil {
		return &missingPath{msg: fmt.Sprintf("path %q is not in the revision", rel)}
	}
	if !info.IsDir() {
		if !configFile(src) {
			return &missingPath{msg: fmt.Sprintf("path %q is not YAML or Terraform", rel)}
		}
		return copyFile(src, filepath.Join(dest, filepath.FromSlash(rel)))
	}
	n := 0
	err = filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != src && (strings.HasPrefix(name, ".") || name == "node_modules" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !configFile(path) {
			return nil
		}
		relPath, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if err := copyFile(path, filepath.Join(dest, filepath.FromSlash(rel), relPath)); err != nil {
			return err
		}
		n++
		return nil
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return &missingPath{msg: fmt.Sprintf("path %q has no YAML or Terraform files", rel)}
	}
	return nil
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func cleanRel(rel string) (string, error) {
	rel = strings.TrimPrefix(rel, "./")
	rel = filepath.ToSlash(filepath.Clean(rel))
	if rel == "." || rel == "" {
		return "", fmt.Errorf("path is empty")
	}
	if rel == ".." || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("path %q is outside the repository", rel)
	}
	return rel, nil
}

func configFile(path string) bool {
	name := filepath.Base(path)
	if name == ".env" || strings.HasPrefix(name, ".env.") || isScopeName(name) {
		return false
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".yaml", ".yml", ".tf":
		return true
	default:
		return false
	}
}

func isScopeName(name string) bool {
	return name == "scope.yaml" || name == "scope.yml"
}

func revExists(repo, rev string) bool {
	_, err := gitOutput(repo, "rev-parse", "--verify", "--quiet", rev+"^{commit}")
	return err == nil
}

func gitOutput(repo string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return nil, fmt.Errorf("git %s: %s", args[0], msg)
	}
	return out, nil
}
