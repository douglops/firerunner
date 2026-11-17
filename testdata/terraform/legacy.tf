resource "cloudflare_filter" "office" {
  zone_id    = "zone-shop"
  expression = "ip.src in {203.0.113.0/24}"
}

resource "cloudflare_firewall_rule" "block_office" {
  zone_id   = "zone-shop"
  filter_id = cloudflare_filter.office.id
  action    = "block"
  priority  = 2
}

resource "cloudflare_firewall_rule" "bypass_bots" {
  zone_id   = "zone-shop"
  filter_id = cloudflare_filter.office.id
  action    = "bypass"
  priority  = 1
  products  = ["waf", "rateLimit"]
}

resource "cloudflare_rate_limit" "login" {
  zone_id   = "zone-shop"
  threshold = 5
  period    = 60
  match {
    request {
      url_pattern = "shop.example.com/login*"
    }
  }
  action {
    mode    = "ban"
    timeout = 600
  }
  correlate {
    by = "nat"
  }
}

resource "cloudflare_rate_limit" "preview" {
  zone_id   = "zone-shop"
  threshold = 10
  period    = 60
  action {
    mode    = "simulate"
    timeout = 0
  }
}
