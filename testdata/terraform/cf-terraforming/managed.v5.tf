# Shaped like cf-terraforming output for a managed ruleset deployment (provider v5).
resource "cloudflare_ruleset" "terraform_managed_resource_efb7b8c949ac4650a09736fc376e9aee" {
  zone_id     = "0da42c8d2132a9ddaf714f9e7c920711"
  name        = "default"
  description = ""
  kind        = "zone"
  phase       = "http_request_firewall_managed"
  rules = [
    {
      action = "skip"
      action_parameters = {
        rules = {
          "efb7b8c949ac4650a09736fc376e9aee" = ["5de7edfa648c4d6891dc3e7f84534ffa"]
        }
      }
      description = "Skip one managed rule on wp-login"
      enabled     = true
      expression  = "(http.request.uri.path eq \"/wp-login.php\")"
      ref         = "skip_wp_login"
    },
    {
      action = "execute"
      action_parameters = {
        id = "efb7b8c949ac4650a09736fc376e9aee"
        overrides = {
          action = "managed_challenge"
          categories = [
            {
              category = "wordpress"
              action   = "log"
              enabled  = true
            },
          ]
          rules = [
            {
              id              = "5de7edfa648c4d6891dc3e7f84534ffa"
              action          = "log"
              enabled         = true
              score_threshold = 40
            },
          ]
        }
      }
      description = "Execute the Cloudflare Managed Ruleset"
      enabled     = true
      expression  = "true"
      ref         = "execute_managed"
    },
  ]
}
