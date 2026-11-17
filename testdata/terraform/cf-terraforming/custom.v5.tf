# Shaped like cf-terraforming output for a zone custom ruleset (provider v5).
resource "cloudflare_ruleset" "terraform_managed_resource_3c5d6e7f8091a2b3c4d5e6f708192a3b" {
  zone_id     = "0da42c8d2132a9ddaf714f9e7c920711"
  name        = "default"
  description = ""
  kind        = "zone"
  phase       = "http_request_firewall_custom"
  rules = [
    {
      action = "skip"
      action_parameters = {
        phases   = ["http_ratelimit", "http_request_firewall_managed", "http_request_sbfm"]
        products = ["bic", "securityLevel"]
        ruleset  = "current"
      }
      description = "Skip office health checks"
      enabled     = true
      expression  = "(http.request.uri.path eq \"/healthz\" and ip.src in {203.0.113.0/24})"
      logging = {
        enabled = false
      }
      ref = "skip_healthz"
    },
    {
      action = "block"
      action_parameters = {
        response = {
          content      = "{\"success\":false}"
          content_type = "application/json"
          status_code  = 403
        }
      }
      description = "Block sqlmap"
      enabled     = true
      expression  = "(http.user_agent contains \"sqlmap\")"
      ref         = "block_sqlmap"
    },
  ]
}
