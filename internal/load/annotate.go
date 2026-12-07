package load

import (
	"github.com/douglops/firerunner/internal/model"
	"gopkg.in/yaml.v3"
)

func annotateRuleset(path string, node *yaml.Node, rs *model.Ruleset) {
	root := unwrap(node)
	rs.Pos = at(path, root)
	if meta := mappingValue(root, "metadata"); meta != nil {
		rs.Metadata.Pos = at(path, meta)
	}
	spec := mappingValue(root, "spec")
	if spec == nil {
		return
	}
	rs.Spec.Pos = at(path, spec)
	if zone := mappingValue(spec, "zone"); zone != nil {
		rs.Spec.Zone.Pos = at(path, zone)
	}
	if phases := sequenceItems(mappingValue(spec, "phases")); phases != nil {
		for i, n := range phases {
			if i >= len(rs.Spec.Phases) {
				break
			}
			annotatePhase(path, n, &rs.Spec.Phases[i])
		}
	}
	if custom := sequenceItems(mappingValue(spec, "custom_rulesets")); custom != nil {
		for i, n := range custom {
			if i >= len(rs.Spec.CustomRulesets) {
				break
			}
			annotateCustom(path, n, &rs.Spec.CustomRulesets[i])
		}
	}
	if managed := sequenceItems(mappingValue(spec, "managed_rulesets")); managed != nil {
		for i, n := range managed {
			if i >= len(rs.Spec.ManagedRulesets) {
				break
			}
			annotateManaged(path, n, &rs.Spec.ManagedRulesets[i])
		}
	}
}

func annotatePhase(path string, node *yaml.Node, ph *model.PhaseBlock) {
	ph.Pos = at(path, node)
	items := sequenceItems(mappingValue(node, "entrypoints"))
	for i, n := range items {
		if i >= len(ph.Entrypoints) {
			break
		}
		annotateEntrypoint(path, n, &ph.Entrypoints[i])
	}
}

func annotateEntrypoint(path string, node *yaml.Node, ep *model.Entrypoint) {
	ep.Pos = at(path, node)
	fillSource(path, node, &ep.Source)
	items := sequenceItems(mappingValue(node, "rules"))
	for i, n := range items {
		if i >= len(ep.Rules) {
			break
		}
		annotateRule(path, n, &ep.Rules[i])
	}
}

func annotateCustom(path string, node *yaml.Node, cr *model.CustomRuleset) {
	cr.Pos = at(path, node)
	items := sequenceItems(mappingValue(node, "rules"))
	for i, n := range items {
		if i >= len(cr.Rules) {
			break
		}
		annotateRule(path, n, &cr.Rules[i])
	}
}

func annotateRule(path string, node *yaml.Node, rule *model.Rule) {
	rule.Pos = at(path, node)
	fillSource(path, node, &rule.Source)
	if ap := mappingValue(node, "action_parameters"); ap != nil && rule.ActionParameters != nil {
		rule.ActionParameters.Pos = at(path, ap)
		annotateOverrides(path, ap, rule.ActionParameters)
		if resp := mappingValue(ap, "response"); resp != nil && rule.ActionParameters.Response != nil {
			rule.ActionParameters.Response.Pos = at(path, resp)
		}
	}
	if rl := mappingValue(node, "ratelimit"); rl != nil && rule.RateLimit != nil {
		rule.RateLimit.Pos = at(path, rl)
	}
	if items := sequenceItems(mappingValue(node, "unresolved")); items != nil {
		for i, n := range items {
			if i >= len(rule.Unresolved) {
				break
			}
			rule.Unresolved[i].Pos = at(path, n)
		}
	}
}

func annotateOverrides(path string, apNode *yaml.Node, ap *model.ActionParameters) {
	ovNode := mappingValue(apNode, "overrides")
	if ovNode == nil || ap.Overrides == nil {
		return
	}
	ap.Overrides.Pos = at(path, ovNode)
	if items := sequenceItems(mappingValue(ovNode, "categories")); items != nil {
		for i, n := range items {
			if i >= len(ap.Overrides.Categories) {
				break
			}
			ap.Overrides.Categories[i].Pos = at(path, n)
		}
	}
	if items := sequenceItems(mappingValue(ovNode, "rules")); items != nil {
		for i, n := range items {
			if i >= len(ap.Overrides.Rules) {
				break
			}
			ap.Overrides.Rules[i].Pos = at(path, n)
		}
	}
}

func annotateManaged(path string, node *yaml.Node, ms *model.ManagedRuleset) {
	ms.Pos = at(path, node)
	items := sequenceItems(mappingValue(node, "rules"))
	for i, n := range items {
		if i >= len(ms.Rules) {
			break
		}
		ms.Rules[i].Pos = at(path, n)
	}
}

func annotateSuite(path string, node *yaml.Node, ts *model.TestSuite) {
	root := unwrap(node)
	ts.Pos = at(path, root)
	if meta := mappingValue(root, "metadata"); meta != nil {
		ts.Metadata.Pos = at(path, meta)
	}
	spec := mappingValue(root, "spec")
	if spec == nil {
		return
	}
	ts.Spec.Pos = at(path, spec)
	items := sequenceItems(mappingValue(spec, "cases"))
	for i, n := range items {
		if i >= len(ts.Spec.Cases) {
			break
		}
		annotateCase(path, n, &ts.Spec.Cases[i])
	}
}

func annotateCase(path string, node *yaml.Node, cs *model.Case) {
	cs.Pos = at(path, node)
	if req := mappingValue(node, "request"); req != nil && cs.Request != nil {
		cs.Request.Pos = at(path, req)
		annotateResponse(path, req, cs.Request)
	}
	if exp := mappingValue(node, "expect"); exp != nil && cs.Expect != nil {
		cs.Expect.Pos = at(path, exp)
	}
	items := sequenceItems(mappingValue(node, "sequence"))
	for i, n := range items {
		if i >= len(cs.Sequence) {
			break
		}
		step := &cs.Sequence[i]
		step.Pos = at(path, n)
		if req := mappingValue(n, "request"); req != nil {
			step.Request.Pos = at(path, req)
			annotateResponse(path, req, &step.Request)
		}
		if exp := mappingValue(n, "expect"); exp != nil {
			step.Expect.Pos = at(path, exp)
		}
	}
}

func annotateResponse(path string, reqNode *yaml.Node, req *model.Request) {
	if req.Response == nil {
		return
	}
	if resp := mappingValue(reqNode, "response"); resp != nil {
		req.Response.Pos = at(path, resp)
	}
}

func fillSource(path string, node *yaml.Node, src *model.Source) {
	if src.File != "" {
		return
	}
	src.File = path
	src.Line = node.Line
	src.Column = node.Column
}

func unwrap(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.DocumentNode {
		if len(node.Content) == 0 {
			return node
		}
		node = node.Content[0]
	}
	return node
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	node = unwrap(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func sequenceItems(node *yaml.Node) []*yaml.Node {
	node = unwrap(node)
	if node == nil || node.Kind != yaml.SequenceNode {
		return nil
	}
	return node.Content
}

func scalar(node *yaml.Node) string {
	node = unwrap(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return node.Value
}

func at(path string, node *yaml.Node) model.Position {
	return model.Position{File: path, Line: lineOf(node), Column: colOf(node)}
}

func lineOf(node *yaml.Node) int {
	node = unwrap(node)
	if node == nil {
		return 0
	}
	return node.Line
}

func colOf(node *yaml.Node) int {
	node = unwrap(node)
	if node == nil {
		return 0
	}
	return node.Column
}
