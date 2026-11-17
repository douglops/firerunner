resource "cloudflare_ruleset" "zone_custom" {
  zone_id = var.zone_id
  name    = "office"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules = [
    {
      ref        = "office"
      expression = "ip.src in {${var.office_cidr}}"
      action     = "block"
    },
  ]
}
