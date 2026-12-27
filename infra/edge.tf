# Internet -> CloudFront -> (private link) -> internal load balancer.
# The load balancer has no public address, so CloudFront cannot be bypassed.

resource "aws_lb" "this" {
  # checkov:skip=CKV_AWS_150:Must be easy to destroy after the demo (A6)
  # checkov:skip=CKV_AWS_91:Access logs need another bucket; the API writes its own audit log
  # checkov:skip=CKV2_AWS_20:HTTPS here needs a certificate and a domain (A1)
  name                       = var.project
  internal                   = true
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.alb.id]
  subnets                    = aws_subnet.private[*].id
  drop_invalid_header_fields = true
}

resource "aws_lb_target_group" "this" {
  # checkov:skip=CKV_AWS_378:HTTPS here needs a certificate and a domain (A1)
  for_each             = { api = { port = 8080, path = "/actuator/health" }, keycloak = { port = 9000, path = "/health/ready" } }
  name                 = "${var.project}-${each.key}"
  vpc_id               = aws_vpc.this.id
  target_type          = "ip"
  protocol             = "HTTP"
  port                 = 8080
  deregistration_delay = 10

  health_check {
    port                = each.value.port
    path                = each.value.path
    interval            = 15
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 5
    matcher             = "200"
  }
}

resource "aws_lb_listener" "http" {
  # checkov:skip=CKV_AWS_2:HTTPS here needs a certificate and a domain (A1)
  # checkov:skip=CKV_AWS_103:HTTPS here needs a certificate and a domain (A1)
  load_balancer_arn = aws_lb.this.arn
  port              = 80
  protocol          = "HTTP"

  # Second line of defence: paths nobody allowed end here.
  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "Not found"
      status_code  = "404"
    }
  }
}

resource "aws_lb_listener_rule" "this" {
  for_each = {
    api      = { priority = 10, paths = ["/api/documents", "/api/documents/*"] }
    keycloak = { priority = 20, paths = ["/realms/threatapi/*", "/resources/*"] }
  }
  listener_arn = aws_lb_listener.http.arn
  priority     = each.value.priority

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.this[each.key].arn
  }

  condition {
    path_pattern {
      values = each.value.paths
    }
  }
}

# --- CloudFront --------------------------------------------------------------------

resource "aws_cloudfront_vpc_origin" "alb" {
  vpc_origin_endpoint_config {
    name                   = var.project
    arn                    = aws_lb.this.arn
    http_port              = 80
    https_port             = 443
    origin_protocol_policy = "http-only"

    origin_ssl_protocols {
      items    = ["TLSv1.2"]
      quantity = 1
    }
  }

  depends_on = [aws_internet_gateway.this, aws_lb_listener.http]
}

# T02: only paths on this list reach us. Runs before any cache or origin.
resource "aws_cloudfront_function" "allow_list" {
  name    = "${var.project}-allow-list"
  runtime = "cloudfront-js-2.0"
  comment = "Allows only the public paths (T02)"
  code    = file("${path.module}/allow-list.js")
}

data "aws_cloudfront_cache_policy" "disabled" {
  name = "Managed-CachingDisabled"
}

data "aws_cloudfront_cache_policy" "static" {
  name = "Managed-CachingOptimized"
}

data "aws_cloudfront_origin_request_policy" "all_viewer" {
  name = "Managed-AllViewer"
}

data "aws_cloudfront_response_headers_policy" "security" {
  name = "Managed-SecurityHeadersPolicy"
}

resource "aws_cloudfront_distribution" "this" {
  # checkov:skip=CKV_AWS_68:No WAF in this demo (A5)
  # checkov:skip=CKV2_AWS_47:No WAF in this demo (A5)
  # checkov:skip=CKV_AWS_86:Access logs need another bucket; the API writes its own audit log
  # checkov:skip=CKV_AWS_174:The minimum TLS version can only be set with an own domain
  # checkov:skip=CKV2_AWS_42:An own certificate needs a domain
  # checkov:skip=CKV_AWS_310:One origin, no failover, in a demo (A6)
  # checkov:skip=CKV_AWS_374:The demo should be reachable from any country
  # checkov:skip=CKV_AWS_305:An API has no default page
  enabled         = true
  comment         = var.project
  is_ipv6_enabled = true
  price_class     = "PriceClass_100"

  origin {
    origin_id   = "alb"
    domain_name = aws_lb.this.dns_name
    vpc_origin_config {
      vpc_origin_id = aws_cloudfront_vpc_origin.alb.id
    }
  }

  # T13: private by default. A new path is never cached unless someone adds it.
  default_cache_behavior {
    target_origin_id           = "alb"
    allowed_methods            = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods             = ["GET", "HEAD"]
    viewer_protocol_policy     = "https-only" # no redirect, so a token never travels over HTTP twice
    cache_policy_id            = data.aws_cloudfront_cache_policy.disabled.id
    origin_request_policy_id   = data.aws_cloudfront_origin_request_policy.all_viewer.id
    response_headers_policy_id = data.aws_cloudfront_response_headers_policy.security.id

    function_association {
      event_type   = "viewer-request"
      function_arn = aws_cloudfront_function.allow_list.arn
    }
  }

  # The only cached path: CSS, scripts and images of the login page.
  ordered_cache_behavior {
    path_pattern               = "/resources/*"
    target_origin_id           = "alb"
    allowed_methods            = ["GET", "HEAD"]
    cached_methods             = ["GET", "HEAD"]
    viewer_protocol_policy     = "https-only"
    cache_policy_id            = data.aws_cloudfront_cache_policy.static.id
    response_headers_policy_id = data.aws_cloudfront_response_headers_policy.security.id

    function_association {
      event_type   = "viewer-request"
      function_arn = aws_cloudfront_function.allow_list.arn
    }
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

output "public_url" {
  value = "https://${aws_cloudfront_distribution.this.domain_name}"
}
