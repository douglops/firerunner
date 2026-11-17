package tfimport

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/nullniverse/firerunner/internal/model"
)

func decodeFirewall(path string, src []byte, block *hclsyntax.Block, filters map[string]*bag) (resource, []model.Diagnostic) {
	b := bagFromBody(block.Body)
	address := block.Labels[0] + "." + block.Labels[1]
	var diags []model.Diagnostic
	expr := ""
	var unresolved []model.Unresolved
	if filterExpr := b.expr("filter_id"); filterExpr != nil {
		ref := ""
		for _, tr := range filterExpr.Variables() {
			ref = traversalString(tr)
		}
		// cloudflare_filter.name.id -> cloudflare_filter.name
		key := strings.TrimSuffix(ref, ".id")
		if fb, ok := filters[key]; ok {
			if e := fb.expr("expression"); e != nil {
				text, refs := expressionText(src, e)
				expr = text
				for _, r := range refs {
					unresolved = append(unresolved, model.Unresolved{Ref: r, Marker: model.MarkerUnknown, Message: "Terraform reference was not reduced"})
					diags = append(diags, diag(model.SevWarning, e.Range(), "filter expression depends on unresolved reference "+r))
				}
			}
		} else if ref != "" {
			expr = sourceText(src, filterExpr.Range())
			unresolved = append(unresolved, model.Unresolved{Ref: ref, Marker: model.MarkerUnknown, Message: "filter_id was not reduced to a filter in this file"})
			diags = append(diags, diag(model.SevWarning, filterExpr.Range(), address+" filter_id "+ref+" was not reduced"))
		}
	}
	if expr == "" {
		expr = "true"
		unresolved = append(unresolved, model.Unresolved{Ref: address + ".filter_id", Marker: model.MarkerUnknown, Message: "firewall rule has no resolvable filter expression"})
	}
	action := b.string("action")
	rule := model.Rule{
		Ref:         block.Labels[1],
		Description: b.string("description"),
		Expression:  expr,
		Action:      action,
		Source:      model.Source{Terraform: address, File: path},
		Unresolved:  unresolved,
	}
	if b.known("paused") && b.bool("paused") {
		enabled := false
		rule.Enabled = &enabled
	}
	switch action {
	case "bypass":
		rule.Action = "skip"
		products, _ := b.strings("products")
		rule.ActionParameters = &model.ActionParameters{Products: products}
		diags = append(diags, diag(model.SevWarning, block.TypeRange, address+" action bypass was imported as skip"))
	case "allow":
		diags = append(diags, diag(model.SevWarning, block.TypeRange, address+" uses legacy action allow"))
	}
	priority := 0
	if b.known("priority") {
		priority = b.int("priority")
	} else {
		priority = 1 << 30
	}
	res := resource{
		Type:    block.Labels[0],
		Name:    "legacy-firewall",
		Title:   "Imported legacy firewall rules",
		Phase:   "http_request_firewall_custom",
		Scope:   "zone",
		Kind:    "zone",
		ZoneID:  b.string("zone_id"),
		Rules:   []model.Rule{rule},
		Pos:     posOf(block.TypeRange),
		Unknown: false,
	}
	_ = priority
	res.Rules[0].Description = fmt.Sprintf("%08d %s", priority, rule.Description)
	return res, diags
}

func decodeRateLimit(path string, src []byte, block *hclsyntax.Block) (resource, []model.Diagnostic) {
	b := bagFromBody(block.Body)
	address := block.Labels[0] + "." + block.Labels[1]
	var diags []model.Diagnostic
	actionBag, _ := nestedOne(b, "action")
	mode := "ban"
	timeout := 0
	if actionBag != nil {
		if actionBag.string("mode") != "" {
			mode = actionBag.string("mode")
		}
		if actionBag.known("timeout") {
			timeout = actionBag.int("timeout")
		}
	}
	var action string
	switch mode {
	case "ban":
		action = "block"
	case "simulate":
		action = "log"
	case "challenge", "js_challenge", "managed_challenge":
		action = mode
	default:
		action = "log"
		diags = append(diags, diag(model.SevWarning, block.TypeRange, address+" action mode "+mode+" is unknown and was imported as log"))
	}
	var unresolved []model.Unresolved
	expr := "true"
	if match, ok := nestedOne(b, "match"); ok {
		if req, ok := nestedOne(match, "request"); ok {
			if e := req.expr("url_pattern"); e != nil {
				text, refs := expressionText(src, e)
				// url_pattern is a legacy glob, not Rules language. Keep the text unresolved.
				expr = "true"
				unresolved = append(unresolved, model.Unresolved{
					Ref:     "url_pattern",
					Marker:  model.MarkerUnknown,
					Message: "legacy url_pattern was not translated: " + text,
				})
				diags = append(diags, diag(model.SevWarning, e.Range(), address+" url_pattern is a legacy glob and was not translated into Rules language"))
				for _, r := range refs {
					unresolved = append(unresolved, model.Unresolved{Ref: r, Marker: model.MarkerUnknown, Message: "url_pattern reference was not reduced"})
				}
			}
		}
	}
	if corr, ok := nestedOne(b, "correlate"); ok && corr.string("by") == "nat" {
		unresolved = append(unresolved, model.Unresolved{
			Ref:     "correlate.by",
			Marker:  model.MarkerUnknown,
			Message: "correlate.by = nat was not rewritten to cf.unique_visitor_id",
		})
		diags = append(diags, diag(model.SevWarning, block.TypeRange, address+" correlate.by = nat is unknown"))
	}
	threshold := b.int("threshold")
	period := b.int("period")
	rule := model.Rule{
		Ref:        block.Labels[1],
		Expression: expr,
		Action:     action,
		Source:     model.Source{Terraform: address, File: path},
		Unresolved: unresolved,
		RateLimit: &model.RateLimit{
			Characteristics:   []string{"cf.colo.id", "ip.src"},
			Period:            period,
			RequestsPerPeriod: &threshold,
			MitigationTimeout: &timeout,
		},
	}
	return resource{
		Type:   block.Labels[0],
		Name:   "legacy-rate-limit",
		Title:  "Imported legacy rate limiting rules",
		Phase:  "http_ratelimit",
		Scope:  "zone",
		Kind:   "zone",
		ZoneID: b.string("zone_id"),
		Rules:  []model.Rule{rule},
		Pos:    posOf(block.TypeRange),
	}, diags
}

// orderLegacyFirewall sorts firewall rules by the priority prefix stuffed into
// the description, then restores the description. Equal priorities keep source
// order and warn.
func orderLegacyFirewall(rules []model.Rule) ([]model.Rule, []model.Diagnostic) {
	type item struct {
		rule     model.Rule
		priority int
		index    int
	}
	var items []item
	for i, rule := range rules {
		priority := 1 << 30
		desc := rule.Description
		if len(desc) >= 8 {
			if n, err := fmt.Sscanf(desc[:8], "%d", &priority); n == 1 && err == nil {
				desc = strings.TrimPrefix(desc[8:], " ")
			}
		}
		rule.Description = desc
		items = append(items, item{rule: rule, priority: priority, index: i})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].priority == items[j].priority {
			return items[i].index < items[j].index
		}
		return items[i].priority < items[j].priority
	})
	var diags []model.Diagnostic
	var out []model.Rule
	for i, item := range items {
		if i > 0 && item.priority == items[i-1].priority && item.priority != 1<<30 {
			diags = append(diags, model.Diagnostic{
				Severity: model.SevWarning,
				Message:  fmt.Sprintf("firewall rules %s and %s share priority %d; source order was kept because the tie break is not documented", items[i-1].rule.Ref, item.rule.Ref, item.priority),
			})
		}
		out = append(out, item.rule)
	}
	return out, diags
}
