package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/douglops/firerunner/internal/load"
	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/tfimport"
)

// loadConfig reads YAML and Terraform, then checks suites against the combined
// ruleset list. override binds every suite to that ruleset name when set.
func loadConfig(paths []string, opt tfimport.Options, override string) (load.Result, error) {
	yamlPaths, tfPaths, err := splitConfigPaths(paths)
	if err != nil {
		return load.Result{}, err
	}
	var result load.Result
	var noYAML error
	if len(yamlPaths) > 0 {
		result, err = load.ReadPaths(yamlPaths)
		if err != nil && strings.Contains(err.Error(), "no YAML") && len(tfPaths) > 0 {
			noYAML = err
			err = nil
			result = load.Result{}
		}
		if err != nil {
			return load.Result{}, err
		}
	}
	if len(tfPaths) > 0 {
		imported, err := tfimport.ImportPaths(tfPaths, opt)
		if err != nil {
			return load.Result{}, err
		}
		result.Rulesets = append(result.Rulesets, imported.Rulesets...)
		result.Diags = append(result.Diags, imported.Diags...)
		result.Documents += len(imported.Rulesets)
		result.Files += countTFFiles(tfPaths)
	}
	if noYAML != nil && len(result.Rulesets) == 0 && len(result.Suites) == 0 && len(result.Diags) == 0 {
		return load.Result{}, noYAML
	}
	result.Diags = append(result.Diags, model.ValidateLoaded(result.Rulesets, result.Suites, override)...)
	return result, nil
}

func countTFFiles(paths []string) int {
	n := 0
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			if strings.EqualFold(filepath.Ext(path), ".tf") {
				n++
			}
			continue
		}
		_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			name := d.Name()
			if strings.HasPrefix(name, ".") || name == ".env" || strings.HasPrefix(name, ".env.") {
				return nil
			}
			if strings.EqualFold(filepath.Ext(name), ".tf") {
				n++
			}
			return nil
		})
	}
	return n
}
