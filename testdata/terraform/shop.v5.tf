# Provider v5: rules is a list of objects. ratelimit is one object.
resource "cloudflare_ruleset" "zone_custom" {
  zone_id = "zone-shop"
  name    = "Zone custom rules"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules = [
    {
      ref         = "skip-healthz"
      description = "Office probes to /healthz skip the rest of this ruleset, rate limiting, and managed rules."
      expression  = "http.request.uri.path eq \"/healthz\" and ip.src in {203.0.113.0/24}"
      action      = "skip"
      enabled     = true
      action_parameters = {
        ruleset = "current"
        phases  = ["http_ratelimit", "http_request_firewall_managed"]
      }
      logging = {
        enabled = true
      }
    },
    {
      ref         = "log-admin-probes"
      description = "Record admin paths and keep evaluating later rules."
      expression  = "starts_with(http.request.uri.path, \"/admin\")"
      action      = "log"
      enabled     = true
    },
    {
      ref         = "block-scanners"
      description = "Block common scanner user agents."
      expression  = "http.user_agent contains \"sqlmap\" or http.user_agent contains \"nikto\""
      action      = "block"
      enabled     = true
    },
    {
      ref         = "challenge-login-bots"
      description = "Managed-challenge low bot scores that post to /login."
      expression  = "http.request.method eq \"POST\" and http.request.uri.path eq \"/login\" and cf.bot_management.score lt 30"
      action      = "managed_challenge"
      enabled     = true
    },
  ]
}

resource "cloudflare_ruleset" "zone_rate_limit" {
  zone_id = "zone-shop"
  name    = "Zone rate limiting rules"
  kind    = "zone"
  phase   = "http_ratelimit"
  rules = [
    {
      ref         = "login-rate-limit"
      description = "Challenge a client IP after the /login POST rate is exceeded, for 10 minutes."
      expression  = "http.request.method eq \"POST\" and http.request.uri.path eq \"/login\""
      action      = "managed_challenge"
      enabled     = true
      ratelimit = {
        characteristics     = ["cf.colo.id", "ip.src"]
        period              = 60
        requests_per_period = 5
        mitigation_timeout  = 600
      }
    },
  ]
}

resource "cloudflare_ruleset" "zone_level_managed_waf" {
  zone_id = "zone-shop"
  name    = "Zone managed rules entry point"
  kind    = "zone"
  phase   = "http_request_firewall_managed"
  rules = [
    {
      ref         = "skip-wp-login-false-positive"
      description = "Skip one managed rule on wp-login."
      expression  = "http.request.uri.path eq \"/wp-login.php\""
      action      = "skip"
      enabled     = true
      action_parameters = {
        rules = {
          "efb7b8c949ac4650a09736fc376e9aee" = ["5de7edfa648c4d6891dc3e7f84534ffa"]
        }
      }
    },
    {
      ref         = "execute-cloudflare-managed"
      description = "Cloudflare Managed Ruleset on WordPress paths."
      expression  = "starts_with(http.request.uri.path, \"/wp-\") or http.request.uri.path eq \"/xmlrpc.php\""
      action      = "execute"
      enabled     = true
      action_parameters = {
        id = "efb7b8c949ac4650a09736fc376e9aee"
        overrides = {
          categories = [
            { category = "wordpress", action = "log", enabled = true },
          ]
          rules = [
            { id = "5de7edfa648c4d6891dc3e7f84534ffa", action = "log", enabled = true },
          ]
        }
      }
    },
  ]
}
