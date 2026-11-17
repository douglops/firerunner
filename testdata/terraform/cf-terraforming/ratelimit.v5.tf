# Shaped like cf-terraforming output for a zone rate limiting ruleset (provider v5).
resource "cloudflare_ruleset" "terraform_managed_resource_a1b2c3d4e5f60718293a4b5c6d7e8f90" {
  zone_id     = "0da42c8d2132a9ddaf714f9e7c920711"
  name        = "default"
  description = ""
  kind        = "zone"
  phase       = "http_ratelimit"
  rules = [
    {
      action      = "managed_challenge"
      description = "Challenge login posts"
      enabled     = true
      expression  = "(http.request.method eq \"POST\" and starts_with(http.request.uri.path, \"/login\"))"
      ref         = "login_posts"
      ratelimit = {
        characteristics     = ["ip.src", "cf.colo.id"]
        counting_expression = "(http.request.method eq \"POST\" and http.response.code eq 401)"
        mitigation_timeout  = 600
        period              = 60
        requests_per_period = 5
        requests_to_origin  = false
      }
    },
    {
      action      = "block"
      description = "Score requests that reach the origin"
      enabled     = true
      expression  = "(starts_with(http.request.uri.path, \"/api/\"))"
      ref         = "api_score"
      ratelimit = {
        characteristics            = ["cf.colo.id", "http.request.uri.path"]
        mitigation_timeout         = 0
        period                     = 10
        requests_to_origin         = true
        score_per_period           = 40
        score_response_header_name = "x-score"
      }
    },
  ]
}
