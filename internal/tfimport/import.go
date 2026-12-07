package tfimport

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/douglops/firerunner/internal/model"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"
)

// Options controls how imported resources are grouped into a Ruleset.
type Options struct {
	// Name overrides metadata.name. The default is the file base name, or
	// "imported" when several files are grouped.
	Name string
	// ZoneName overrides spec.zone.name. The default is the zone id when one
	// is present, because HCL does not carry the zone hostname.
	ZoneName string
}

// Result is the rulesets and diagnostics produced from HCL.
type Result struct {
	Rulesets []*model.Ruleset
	Diags    []model.Diagnostic
}

// ImportPaths reads .tf files at the given files and directories.
func ImportPaths(paths []string, opt Options) (Result, error) {
	var files []string
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return Result{}, err
		}
		if !info.IsDir() {
			if strings.EqualFold(filepath.Ext(path), ".tf") {
				files = append(files, path)
			}
			continue
		}
		found, err := tfFiles(path)
		if err != nil {
			return Result{}, err
		}
		files = append(files, found...)
	}
	sort.Strings(files)
	var result Result
	var resources []resource
	for _, path := range files {
		got, diags := importFile(path)
		result.Diags = append(result.Diags, diags...)
		resources = append(resources, got...)
	}
	if len(resources) == 0 {
		return result, nil
	}
	rs, diags := group(resources, opt, files)
	result.Diags = append(result.Diags, diags...)
	if rs != nil {
		result.Rulesets = append(result.Rulesets, rs)
	}
	return result, nil
}

// Marshal writes rulesets as YAML documents separated by ---.
func Marshal(rulesets []*model.Ruleset) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	for _, rs := range rulesets {
		if err := enc.Encode(rs); err != nil {
			_ = enc.Close()
			return nil, err
		}
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func tfFiles(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			if name == "node_modules" || name == "bin" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(name, ".") || name == ".env" || strings.HasPrefix(name, ".env.") {
			return nil
		}
		if strings.EqualFold(filepath.Ext(name), ".tf") {
			out = append(out, path)
		}
		return nil
	})
	return out, err
}

type resource struct {
	Type    string
	Name    string
	Address string
	Phase   string
	Kind    string
	Scope   string
	ZoneID  string
	Title   string
	Rules   []model.Rule
	Pos     model.Position
	Unknown bool
}

func importFile(path string) ([]resource, []model.Diagnostic) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, []model.Diagnostic{{Severity: model.SevError, File: path, Message: err.Error()}}
	}
	parser := hclparse.NewParser()
	f, diags := parser.ParseHCL(data, path)
	if diags.HasErrors() {
		return nil, hclDiags(diags)
	}
	body, ok := f.Body.(*hclsyntax.Body)
	if !ok {
		return nil, []model.Diagnostic{{Severity: model.SevError, File: path, Message: "HCL body is not native syntax"}}
	}
	var blocks []*hclsyntax.Block
	filters := map[string]*bag{}
	for _, block := range body.Blocks {
		if block.Type != "resource" || len(block.Labels) < 2 {
			continue
		}
		blocks = append(blocks, block)
		if block.Labels[0] == "cloudflare_filter" {
			filters[block.Labels[0]+"."+block.Labels[1]] = bagFromBody(block.Body)
		}
	}
	var out []resource
	var warnings []model.Diagnostic
	for _, block := range blocks {
		switch block.Labels[0] {
		case "cloudflare_ruleset":
			res, ws := decodeRuleset(path, data, block)
			out = append(out, res)
			warnings = append(warnings, ws...)
		case "cloudflare_firewall_rule":
			res, ws := decodeFirewall(path, data, block, filters)
			out = append(out, res)
			warnings = append(warnings, ws...)
		case "cloudflare_rate_limit":
			res, ws := decodeRateLimit(path, data, block)
			out = append(out, res)
			warnings = append(warnings, ws...)
		}
	}
	return out, warnings
}

func decodeRuleset(path string, src []byte, block *hclsyntax.Block) (resource, []model.Diagnostic) {
	var diags []model.Diagnostic
	b := bagFromBody(block.Body)
	res := resource{
		Type:    block.Labels[0],
		Name:    block.Labels[1],
		Address: block.Labels[0] + "." + block.Labels[1],
		Pos:     posOf(block.TypeRange),
		Title:   b.string("name"),
	}
	if b.present("zone_id") {
		res.Scope = "zone"
		res.ZoneID = b.string("zone_id")
		if !b.known("zone_id") {
			res.ZoneID = ""
			diags = append(diags, b.warn("zone_id", res.Address+" zone_id is unresolved; it is not used as an API call"))
		}
	} else if b.present("account_id") {
		res.Scope = "account"
	} else {
		res.Scope = "zone"
	}
	res.Kind = b.string("kind")
	if res.Kind == "" {
		if res.Scope == "account" {
			res.Kind = "root"
		} else {
			res.Kind = "zone"
		}
	}
	res.Phase = b.string("phase")
	if res.Phase == "" && b.present("phase") && !b.known("phase") {
		diags = append(diags, b.warn("phase", res.Address+" phase is unresolved and was not guessed"))
		res.Unknown = true
	}
	if dynamic(block.Body, "rules") {
		diags = append(diags, diag(model.SevWarning, block.TypeRange, res.Address+" has a dynamic rules block; the rule list is unknown and was not expanded"))
		res.Unknown = true
		res.Rules = []model.Rule{unknownRule(res.Address, "dynamic.rules", "dynamic rules block was not expanded")}
		return res, diags
	}
	rules, more := decodeRules(res.Address, src, b)
	res.Rules = rules
	diags = append(diags, more...)
	return res, diags
}

func decodeRules(address string, src []byte, b *bag) ([]model.Rule, []model.Diagnostic) {
	var diags []model.Diagnostic
	var rules []model.Rule
	if bodies := b.blocks["rules"]; len(bodies) > 0 {
		for i, body := range bodies {
			rule, ds := ruleFromBag(address, i, bagFromBody(body), src)
			rules = append(rules, rule)
			diags = append(diags, ds...)
		}
		return rules, diags
	}
	attr, ok := b.attrs["rules"]
	if !ok {
		return nil, nil
	}
	switch expr := attr.Expr.(type) {
	case *hclsyntax.TupleConsExpr:
		for i, el := range expr.Exprs {
			eb, unknown := bagFromExpr(el)
			if unknown {
				diags = append(diags, diag(model.SevWarning, el.Range(), fmt.Sprintf("%s rules[%d] is not a literal object; it was not expanded", address, i)))
				rules = append(rules, unknownRule(address, fmt.Sprintf("rules[%d]", i), "rule object could not be reduced"))
				continue
			}
			rule, ds := ruleFromBag(address, i, eb, src)
			rules = append(rules, rule)
			diags = append(diags, ds...)
		}
	default:
		if list, ok := asList(attr.Expr); ok && len(list) == 1 {
			// A one-element list that was not a tuple constructor still counts.
			_ = list
		}
		diags = append(diags, diag(model.SevWarning, attr.Expr.Range(), address+" rules value is not a literal list; the rule list is unknown"))
		rules = append(rules, unknownRule(address, "rules", "rules list could not be reduced"))
	}
	return rules, diags
}

func ruleFromBag(address string, index int, b *bag, src []byte) (model.Rule, []model.Diagnostic) {
	var diags []model.Diagnostic
	ref := b.string("ref")
	if ref == "" {
		ref = fmt.Sprintf("rules-%d", index)
	}
	rule := model.Rule{
		Ref:         ref,
		ID:          b.string("id"),
		Description: b.string("description"),
		Action:      b.string("action"),
		Source: model.Source{
			Terraform: fmt.Sprintf("%s.rules[%d]", address, index),
		},
	}
	switch rule.Action {
	case "", "block", "challenge", "js_challenge", "managed_challenge", "log", "skip", "execute", "allow", "bypass":
	default:
		diags = append(diags, b.at(model.SevWarning, "rule "+ref+" action "+rule.Action+" is outside the firerunner v1 set and is not simulated"))
	}
	if expr := b.expr("expression"); expr != nil {
		text, refs := expressionText(src, expr)
		rule.Expression = text
		for _, r := range refs {
			rule.Unresolved = append(rule.Unresolved, model.Unresolved{
				Ref:     r,
				Marker:  model.MarkerUnknown,
				Message: "Terraform reference was not reduced to a literal",
			})
			diags = append(diags, diag(model.SevWarning, expr.Range(), fmt.Sprintf("rule %s depends on unresolved reference %s", ref, r)))
		}
	}
	if b.known("enabled") {
		v := b.bool("enabled")
		rule.Enabled = &v
	} else if b.present("enabled") {
		diags = append(diags, b.warn("enabled", "rule "+ref+" enabled is unresolved"))
		rule.Unresolved = append(rule.Unresolved, model.Unresolved{Ref: "enabled", Marker: model.MarkerUnknown, Message: "enabled could not be reduced"})
	}
	if ap, ds := actionParams(b); ap != nil || len(ds) > 0 {
		rule.ActionParameters = ap
		diags = append(diags, ds...)
		if ap == nil {
			rule.Unresolved = append(rule.Unresolved, model.Unresolved{
				Ref:     "action_parameters",
				Marker:  model.MarkerUnknown,
				Message: "action_parameters has more than one list element and was not guessed",
			})
		}
	}
	if lg, ok := nestedOne(b, "logging"); ok {
		switch {
		case lg.unknownList:
			diags = append(diags, lg.at(model.SevWarning, "rule "+ref+" logging value is unknown and was not guessed"))
		case lg.known("enabled"):
			v := lg.bool("enabled")
			rule.Logging = &model.Logging{Enabled: &v}
		case lg.present("enabled"):
			diags = append(diags, lg.warn("enabled", "rule "+ref+" logging.enabled is unresolved"))
			rule.Unresolved = append(rule.Unresolved, model.Unresolved{Ref: "logging.enabled", Marker: model.MarkerUnknown, Message: "logging.enabled could not be reduced"})
		}
	}
	if ecc, ok := nestedOne(b, "exposed_credential_check"); ok && !ecc.unknownList {
		diags = append(diags, ecc.at(model.SevWarning, "rule "+ref+" has exposed_credential_check; that check is not simulated. The rule action still follows the expression"))
	}
	if rl, extra, ds := rateLimit(b, src); rl != nil || len(ds) > 0 || len(extra) > 0 {
		rule.RateLimit = rl
		rule.Unresolved = append(rule.Unresolved, extra...)
		diags = append(diags, ds...)
	}
	if rule.Source.Terraform != "" {
		// File and line are filled from the expression when it has a range.
		if expr := b.expr("expression"); expr != nil {
			p := posOf(expr.Range())
			rule.Source.File = p.File
			rule.Source.Line = p.Line
			rule.Source.Column = p.Column
		}
	}
	return rule, diags
}

func actionParams(b *bag) (*model.ActionParameters, []model.Diagnostic) {
	nb, ok := nestedOne(b, "action_parameters")
	if !ok {
		return nil, nil
	}
	if nb.unknownList {
		return nil, []model.Diagnostic{nb.at(model.SevWarning, "action_parameters has more than one list element; elements are not merged and the value is unknown")}
	}
	ap := &model.ActionParameters{}
	var diags []model.Diagnostic
	ap.ID = nb.string("id")
	ap.Ruleset = nb.string("ruleset")
	ap.Phase = nb.string("phase")
	ap.Version = nb.string("version")
	if ap.Phase != "" {
		// Checked against the cloudflare provider v4 and v5 ruleset schemas on
		// 2026-11-17. Both publish phases, ruleset, rulesets, rules, and
		// products. Neither lists action_parameters.phase. The API does.
		diags = append(diags, nb.at(model.SevWarning, "action_parameters.phase is not in the cloudflare provider v4 or v5 ruleset schema; Terraform may reject it. The API value was kept"))
	}
	if ss, ok := nb.strings("phases"); ok {
		ap.Phases = ss
	}
	if ss, ok := nb.strings("products"); ok {
		ap.Products = ss
	}
	if ss, ok := nb.strings("rulesets"); ok {
		ap.Rulesets = ss
	}
	if m, ok := nb.stringMap("rules"); ok {
		ap.Rules = m
	}
	if ov, ok := nestedOne(nb, "overrides"); ok {
		ap.Overrides = overrides(ov)
		if ap.Overrides != nil {
			for _, rule := range ap.Overrides.Rules {
				if rule.ScoreThreshold != nil {
					diags = append(diags, nb.at(model.SevWarning, "rule override "+rule.ID+" sets score_threshold, which is recorded and not simulated"))
				}
			}
		}
	}
	ap.Response = blockResponse(nb)
	if ap.ID == "" && ap.Ruleset == "" && ap.Phase == "" && len(ap.Phases) == 0 && len(ap.Products) == 0 && len(ap.Rulesets) == 0 && len(ap.Rules) == 0 && ap.Overrides == nil && ap.Response == nil {
		return nil, diags
	}
	return ap, diags
}

func blockResponse(nb *bag) *model.CustomResponse {
	src := nb
	if body, ok := nestedOne(nb, "response"); ok && !body.unknownList {
		src = body
	} else if !nb.present("content") && !nb.present("content_type") && !nb.present("status_code") {
		return nil
	}
	resp := &model.CustomResponse{
		Content:     src.string("content"),
		ContentType: src.string("content_type"),
	}
	if src.known("status_code") {
		resp.StatusCode = src.int("status_code")
	}
	if resp.StatusCode == 0 && resp.Content == "" && resp.ContentType == "" {
		return nil
	}
	return resp
}

func overrides(b *bag) *model.Overrides {
	ov := &model.Overrides{}
	ov.Action = b.string("action")
	if b.known("enabled") {
		v := b.bool("enabled")
		ov.Enabled = &v
	}
	for _, body := range b.blocks["categories"] {
		cb := bagFromBody(body)
		item := model.CategoryOverride{Category: cb.string("category"), Action: cb.string("action")}
		if cb.known("enabled") {
			v := cb.bool("enabled")
			item.Enabled = &v
		}
		ov.Categories = append(ov.Categories, item)
	}
	if len(ov.Categories) == 0 {
		if bags, ok := b.objectList("categories"); ok {
			for _, cb := range bags {
				item := model.CategoryOverride{Category: cb.string("category"), Action: cb.string("action")}
				if cb.known("enabled") {
					v := cb.bool("enabled")
					item.Enabled = &v
				}
				ov.Categories = append(ov.Categories, item)
			}
		}
	}
	for _, body := range b.blocks["rules"] {
		rb := bagFromBody(body)
		item := model.RuleOverride{ID: rb.string("id"), Action: rb.string("action")}
		if rb.known("enabled") {
			v := rb.bool("enabled")
			item.Enabled = &v
		}
		if rb.known("score_threshold") {
			n := rb.int("score_threshold")
			item.ScoreThreshold = &n
		}
		ov.Rules = append(ov.Rules, item)
	}
	if len(ov.Rules) == 0 {
		if bags, ok := b.objectList("rules"); ok {
			for _, rb := range bags {
				item := model.RuleOverride{ID: rb.string("id"), Action: rb.string("action")}
				if rb.known("enabled") {
					v := rb.bool("enabled")
					item.Enabled = &v
				}
				if rb.known("score_threshold") {
					n := rb.int("score_threshold")
					item.ScoreThreshold = &n
				}
				ov.Rules = append(ov.Rules, item)
			}
		}
	}
	return ov
}

func rateLimit(b *bag, src []byte) (*model.RateLimit, []model.Unresolved, []model.Diagnostic) {
	nb, ok := nestedOne(b, "ratelimit")
	if !ok {
		return nil, nil, nil
	}
	if nb.unknownList {
		return nil, nil, []model.Diagnostic{nb.at(model.SevWarning, "ratelimit has more than one list element; elements are not merged and the value is unknown")}
	}
	rl := &model.RateLimit{}
	var unresolved []model.Unresolved
	var diags []model.Diagnostic
	if ss, ok := nb.strings("characteristics"); ok {
		rl.Characteristics = ss
	}
	if nb.known("period") {
		rl.Period = nb.int("period")
	}
	if nb.known("requests_per_period") {
		n := nb.int("requests_per_period")
		rl.RequestsPerPeriod = &n
	}
	if nb.known("score_per_period") {
		n := nb.int("score_per_period")
		rl.ScorePerPeriod = &n
	}
	rl.ScoreResponseHeaderName = nb.string("score_response_header_name")
	if nb.known("mitigation_timeout") {
		n := nb.int("mitigation_timeout")
		rl.MitigationTimeout = &n
	}
	if expr := nb.expr("counting_expression"); expr != nil {
		text, refs := expressionText(src, expr)
		rl.CountingExpression = &text
		for _, r := range refs {
			unresolved = append(unresolved, model.Unresolved{
				Ref:     r,
				Marker:  model.MarkerUnknown,
				Message: "counting_expression reference was not reduced to a literal",
			})
			diags = append(diags, diag(model.SevWarning, expr.Range(), "counting_expression depends on unresolved reference "+r))
		}
	}
	if nb.known("requests_to_origin") {
		v := nb.bool("requests_to_origin")
		rl.RequestsToOrigin = &v
	}
	return rl, unresolved, diags
}

func nestedOne(b *bag, name string) (*bag, bool) {
	if bodies := b.blocks[name]; len(bodies) == 1 {
		return bagFromBody(bodies[0]), true
	}
	if bodies := b.blocks[name]; len(bodies) > 1 {
		nb := bagFromBody(bodies[0])
		nb.unknownList = true
		return nb, true
	}
	expr := b.expr(name)
	if expr == nil {
		return nil, false
	}
	switch expr := expr.(type) {
	case *hclsyntax.ObjectConsExpr:
		nb, _ := bagFromExpr(expr)
		return nb, true
	case *hclsyntax.TupleConsExpr:
		if len(expr.Exprs) == 1 {
			nb, unknown := bagFromExpr(expr.Exprs[0])
			if unknown {
				nb = &bag{unknownList: true, origin: posOf(expr.Range())}
			}
			return nb, true
		}
		return &bag{unknownList: true, origin: posOf(expr.Range())}, true
	default:
		if v, ok := knownValue(expr); ok && v.Type().IsTupleType() && v.LengthInt() == 1 {
			// Wholly known one-element list of an object. Rebuild from the value.
			return bagFromValue(v.Index(cty.NumberIntVal(0))), true
		}
		if v, ok := knownValue(expr); ok && v.Type().IsObjectType() {
			return bagFromValue(v), true
		}
		return &bag{unknownList: true, origin: posOf(expr.Range())}, true
	}
}

func unknownRule(address, ref, message string) model.Rule {
	return model.Rule{
		Ref:        ref,
		Expression: "true",
		Action:     "log",
		Unresolved: []model.Unresolved{{
			Ref:     address + "." + ref,
			Marker:  model.MarkerUnknown,
			Message: message,
		}},
	}
}

func dynamic(body *hclsyntax.Body, name string) bool {
	for _, block := range body.Blocks {
		if block.Type == "dynamic" && len(block.Labels) > 0 && block.Labels[0] == name {
			return true
		}
	}
	return false
}

func group(resources []resource, opt Options, files []string) (*model.Ruleset, []model.Diagnostic) {
	var diags []model.Diagnostic
	if len(resources) == 0 {
		return nil, diags
	}
	name := opt.Name
	if name == "" {
		if len(files) == 1 {
			name = strings.TrimSuffix(filepath.Base(files[0]), filepath.Ext(files[0]))
		} else {
			name = "imported"
		}
	}
	zone := opt.ZoneName
	if zone == "" {
		for _, res := range resources {
			if res.ZoneID != "" {
				zone = res.ZoneID
				break
			}
		}
	}
	if zone == "" {
		zone = "unknown.example"
		diags = append(diags, model.Diagnostic{
			Severity: model.SevWarning,
			Message:  "import found no zone hostname; spec.zone.name is a placeholder and was not looked up",
		})
	}
	rs := &model.Ruleset{
		APIVersion: model.APIVersion,
		Kind:       model.KindRuleset,
		Metadata:   model.Metadata{Name: name},
		Spec:       model.RulesetSpec{Zone: model.Zone{Name: zone}},
	}
	phases := map[string]*model.PhaseBlock{}
	var order []string
	add := func(res resource) {
		if res.Phase == "" {
			return
		}
		ph := phases[res.Phase]
		if ph == nil {
			ph = &model.PhaseBlock{Name: model.PhaseName(res.Phase)}
			phases[res.Phase] = ph
			order = append(order, res.Phase)
		}
		for i := range ph.Entrypoints {
			if ph.Entrypoints[i].Ref == res.Name {
				ph.Entrypoints[i].Rules = append(ph.Entrypoints[i].Rules, res.Rules...)
				return
			}
		}
		ph.Entrypoints = append(ph.Entrypoints, model.Entrypoint{
			Ref:   res.Name,
			Name:  res.Title,
			Scope: res.Scope,
			Kind:  res.Kind,
			Rules: res.Rules,
		})
	}
	for _, res := range resources {
		switch res.Kind {
		case "custom":
			rs.Spec.CustomRulesets = append(rs.Spec.CustomRulesets, model.CustomRuleset{
				Ref:   res.Name,
				Name:  res.Title,
				Rules: res.Rules,
			})
			diags = append(diags, model.Diagnostic{
				Severity: model.SevWarning,
				File:     res.Pos.File,
				Line:     res.Pos.Line,
				Column:   res.Pos.Column,
				Message:  res.Address + " is kind custom and was imported as spec.custom_rulesets ref " + res.Name + ". Execute rules use the API ruleset id, which this HCL does not contain, so the link was not guessed",
			})
		case "managed":
			diags = append(diags, model.Diagnostic{
				Severity: model.SevWarning,
				File:     res.Pos.File,
				Line:     res.Pos.Line,
				Column:   res.Pos.Column,
				Message:  res.Address + " is kind managed. That is not an entry point, and the managed-rule bodies were not invented",
			})
		default:
			add(res)
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, aok := model.LookupPhase(order[i])
		b, bok := model.LookupPhase(order[j])
		if !aok || !bok {
			return order[i] < order[j]
		}
		return a.Order < b.Order
	})
	for _, name := range order {
		block := phases[name]
		sort.SliceStable(block.Entrypoints, func(i, j int) bool {
			if block.Entrypoints[i].Scope == block.Entrypoints[j].Scope {
				return false
			}
			return block.Entrypoints[i].Scope == "account"
		})
		// Drop an entry point that received no rules from an empty legacy filter.
		var keep []model.Entrypoint
		for _, ep := range block.Entrypoints {
			if ep.Ref == "legacy-firewall" {
				ordered, more := orderLegacyFirewall(ep.Rules)
				ep.Rules = ordered
				diags = append(diags, more...)
			}
			if len(ep.Rules) == 0 {
				continue
			}
			keep = append(keep, ep)
		}
		block.Entrypoints = keep
		if len(block.Entrypoints) == 0 {
			continue
		}
		rs.Spec.Phases = append(rs.Spec.Phases, *block)
	}
	return rs, diags
}
