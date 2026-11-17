# Shaped like the exposed-credential Terraform sample (provider v4).
# The sample's action is rewrite, which firerunner v1 does not simulate.
resource "cloudflare_ruleset" "terraform_managed_resource_exposed_creds" {
  account_id  = "0123456789abcdef0123456789abcdef"
  name        = "Custom ruleset checking for exposed credentials"
  description = ""
  kind        = "custom"
  phase       = "http_request_firewall_custom"

  rules {
    ref         = "check_for_exposed_creds"
    description = "Record posts to login.php when credentials are exposed"
    expression  = "(http.request.method eq \"POST\" and http.request.uri.path eq \"/login.php\")"
    action      = "log"
    enabled     = true
    exposed_credential_check {
      username_expression = "url_decode(http.request.body.form[\"username\"][0])"
      password_expression = "url_decode(http.request.body.form[\"password\"][0])"
    }
  }
}
