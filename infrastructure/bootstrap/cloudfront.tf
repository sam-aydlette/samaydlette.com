# =============================================================================
# CloudFront edge — managed here in the bootstrap (foundational) stack
# =============================================================================
# The distribution that serves the whole site (and proxies the Silk Reeling app)
# is foundational, rarely-changing infrastructure. It is managed here, in the
# manually-applied bootstrap stack with local state, for the same reasons the
# IAM trust layer is: it should change deliberately, not be re-applied on every
# website deploy. The per-deploy pipeline in ../ keeps READING it through
# `data "aws_cloudfront_distribution" "website"`, so a routine website deploy
# never plans or mutates the distribution.
#
# This configuration was reconciled byte-for-byte against the live distribution
# (terraform plan == "No changes") before being committed, including the
# custom_error_response entries that route 403/404 to the styled /404.html page.
#
# To bring it under management on a fresh bootstrap state:
#   terraform import aws_cloudfront_origin_access_control.website <OAC_ID>
#   terraform import aws_cloudfront_distribution.website          <DISTRIBUTION_ID>
# then `terraform plan` should report no changes.
# =============================================================================

# ACM certificate for the aliases (must be in us-east-1 for CloudFront).
data "aws_acm_certificate" "website" {
  provider    = aws.us_east_1
  domain      = var.domain_name
  statuses    = ["ISSUED"]
  most_recent = true
}

# AWS-managed cache / origin-request policies used by the /silk-reeling/api/* behavior.
# These are well-known global managed policies (same IDs in every account); read
# by name so no magic IDs are hard-coded.
data "aws_cloudfront_cache_policy" "caching_disabled" {
  name = "Managed-CachingDisabled"
}

data "aws_cloudfront_origin_request_policy" "all_viewer_except_host" {
  name = "Managed-AllViewerExceptHostHeader"
}

# The viewer-request function that strips the /silk-reeling prefix before the
# request reaches the API Gateway origin. Referenced (not managed) here so its
# code is not duplicated; it is published out-of-band from
# ../cloudfront/silk-reeling-strip-prefix.js.
data "aws_cloudfront_function" "strip_prefix" {
  name  = "silk-reeling-strip-prefix"
  stage = "LIVE"
}

# Directory URLs ("/trust/") resolve to their index.html, and a bare directory
# ("/trust") redirects to it, at the edge. Managed here, unlike strip_prefix,
# so the code that runs is the code in the repository.
resource "aws_cloudfront_function" "directory_index" {
  name    = "samaydlette-directory-index"
  runtime = "cloudfront-js-2.0"
  comment = "Serve index.html for directory URLs (S3 REST origin has no index documents)"
  publish = true
  code    = file("${path.module}/../cloudfront/directory-index.js")
}

# Origin Access Control: lets CloudFront (and only CloudFront) read the private
# S3 origin via SigV4. Managed here; the S3 bucket policy in ../ already trusts
# the distribution ARN.
resource "aws_cloudfront_origin_access_control" "website" {
  name                              = "${var.domain_name}-oac"
  description                       = "OAC for ${var.domain_name}"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

# Security headers delivered at the edge to the static site: HSTS, X-Frame-Options,
# X-Content-Type-Options, Referrer-Policy, X-XSS-Protection, and an enforcing
# Content-Security-Policy. The CSP was rolled out report-only first and verified
# clean (headless, no violations across the dynamic pages) before enforcing. It
# allows no frames: the one video on activities.html is a linked thumbnail, and
# the podcasts play through the native audio element, below.
# media-src allows the podcast audio the activities page plays natively:
# ochelli.com, and libsyn's stable episode URL (traffic.libsyn.com), which
# redirects to a signed, expiring URL on content.libsyn.com. CSP checks every
# redirect hop, so both libsyn hosts are needed.
# Permissions-Policy turns off powerful browser features the static pages never
# use, and COOP/CORP keep the pages out of other origins' windows and no-cors
# loads. COEP is credentialless rather than require-corp: the podcast audio is a
# cross-origin no-cors load whose hosts send no CORP header; credentialless lets
# it load without cookies. Any cross-origin frame would need its own COEP, so the
# site embeds none.
# style-src is 'self' only: no page carries a <style> block or style="" attribute,
# and Cytoscape's injected container rule is pre-empted (boundary-map.css; the
# stylesheet <link> carries the id Cytoscape checks for). Styles set through the
# CSSOM (element.style.x = ...) are not governed by CSP.
# Attached to the default (static-site) behavior only; the /silk-reeling/*
# application path has its own policy below, because this CSP would break it.
resource "aws_cloudfront_response_headers_policy" "website" {
  name    = "${replace(var.domain_name, ".", "-")}-security-headers"
  comment = "Baseline security headers for ${var.domain_name}"

  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 31536000
      include_subdomains         = true
      preload                    = true
      override                   = true
    }
    content_type_options {
      override = true
    }
    frame_options {
      frame_option = "DENY"
      override     = true
    }
    referrer_policy {
      referrer_policy = "strict-origin-when-cross-origin"
      override        = true
    }
    content_security_policy {
      content_security_policy = join("; ", [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "media-src 'self' https://ochelli.com https://traffic.libsyn.com https://content.libsyn.com",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "object-src 'none'",
      ])
      override = true
    }
    xss_protection {
      mode_block = true
      protection = true
      override   = true
    }
  }

  custom_headers_config {
    items {
      header   = "Permissions-Policy"
      value    = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
      override = true
    }
    items {
      header   = "Cross-Origin-Opener-Policy"
      value    = "same-origin"
      override = true
    }
    items {
      header   = "Cross-Origin-Resource-Policy"
      value    = "same-origin"
      override = true
    }
    items {
      header   = "Cross-Origin-Embedder-Policy"
      value    = "credentialless"
      override = true
    }
  }
}

# FedRAMP JSON Schemas (FRC-CSO-JSN): public JSON must be readable by web apps on
# other origins (CORS), with Content-Type application/json and nosniff. The same
# headers as the site's policy above, plus CORS for any origin, for GET and HEAD
# (simple requests, which need no preflight) and without credentials. Attached
# only to /.well-known/*, so the pages stay same-origin. Cross-Origin-Resource-
# Policy stays same-origin: it governs no-cors loads, and a CORS fetch is allowed
# by the CORS headers.
resource "aws_cloudfront_response_headers_policy" "public_json" {
  name    = "${replace(var.domain_name, ".", "-")}-public-json"
  comment = "Site security headers plus CORS for the public JSON under /.well-known/"

  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 31536000
      include_subdomains         = true
      preload                    = true
      override                   = true
    }
    content_type_options {
      override = true
    }
    frame_options {
      frame_option = "DENY"
      override     = true
    }
    referrer_policy {
      referrer_policy = "strict-origin-when-cross-origin"
      override        = true
    }
    content_security_policy {
      content_security_policy = join("; ", [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "media-src 'self' https://ochelli.com https://traffic.libsyn.com https://content.libsyn.com",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "object-src 'none'",
      ])
      override = true
    }
    xss_protection {
      mode_block = true
      protection = true
      override   = true
    }
  }

  cors_config {
    access_control_allow_credentials = false
    access_control_allow_origins {
      items = ["*"]
    }
    access_control_allow_methods {
      items = ["GET", "HEAD"]
    }
    access_control_allow_headers {
      items = ["*"]
    }
    access_control_max_age_sec = 86400
    origin_override            = true
  }

  custom_headers_config {
    items {
      header   = "Permissions-Policy"
      value    = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
      override = true
    }
    items {
      header   = "Cross-Origin-Opener-Policy"
      value    = "same-origin"
      override = true
    }
    items {
      header   = "Cross-Origin-Resource-Policy"
      value    = "same-origin"
      override = true
    }
    items {
      header   = "Cross-Origin-Embedder-Policy"
      value    = "credentialless"
      override = true
    }
  }
}

# Security headers for the Silk Reeling app (/silk-reeling/*). The same
# transport and framing headers as the site, with a CSP fitted to what the app
# loads: the MediaPipe runtime and its WebAssembly from jsDelivr (pinned to the
# tasks-vision version the app bundle pins; move both together), the pose model
# from Google's model bucket, and the Cognito token endpoint. 'wasm-unsafe-eval'
# permits compiling WebAssembly; it does not permit JavaScript eval. The OAuth
# authorize step is a top-level navigation, so it needs no form-action source.
# The camera is the one browser feature the app uses.
resource "aws_cloudfront_response_headers_policy" "silk_reeling" {
  name    = "${local.domain_dashed}-silk-reeling-security-headers"
  comment = "Security headers for the Silk Reeling app on ${var.domain_name}"

  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 31536000
      include_subdomains         = true
      preload                    = true
      override                   = true
    }
    content_type_options {
      override = true
    }
    frame_options {
      frame_option = "DENY"
      override     = true
    }
    referrer_policy {
      referrer_policy = "strict-origin-when-cross-origin"
      override        = true
    }
    content_security_policy {
      content_security_policy = join("; ", [
        "default-src 'self'",
        "script-src 'self' 'wasm-unsafe-eval' ${local.silk_reeling_mediapipe}",
        "connect-src 'self' ${local.silk_reeling_mediapipe} https://storage.googleapis.com/mediapipe-models/ https://${local.silk_reeling_cognito_domain}",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "object-src 'none'",
      ])
      override = true
    }
    xss_protection {
      mode_block = true
      protection = true
      override   = true
    }
  }

  custom_headers_config {
    items {
      header   = "Permissions-Policy"
      value    = "camera=(self), microphone=(), geolocation=(), payment=(), usb=()"
      override = true
    }
    items {
      header   = "Cross-Origin-Opener-Policy"
      value    = "same-origin"
      override = true
    }
    items {
      header   = "Cross-Origin-Resource-Policy"
      value    = "same-origin"
      override = true
    }
    # COEP, as on the static site (ZAP 90004-2). credentialless, not require-corp:
    # the app's cross-origin loads (MediaPipe from jsDelivr, models from
    # storage.googleapis.com, Cognito) are either no-cors script loads, which
    # credentialless allows without credentials, or CORS fetches, which COEP
    # does not affect. require-corp would need a CORP header the CDNs do not send.
    items {
      header   = "Cross-Origin-Embedder-Policy"
      value    = "credentialless"
      override = true
    }
  }
}

resource "aws_cloudfront_distribution" "website" {
  # Scanner findings that describe this distribution's deliberate posture, each
  # classified here at scan-time (not silently dropped) and tracked in the POA&M
  # register. (CKV2_AWS_32, response-headers policy, is now resolved — a policy is
  # attached to the default behavior below — so its skip is removed; POAM-031 closed.)
  # checkov:skip=CKV_AWS_310:Risk-accepted (DEC-009). The two origins serve different paths (the static site and the Silk Reeling API), not a redundant pair; failover would need a second region's copy of the site bucket.
  # checkov:skip=CKV_AWS_86:False positive (DEC-051). Access logs are delivered by standard logging v2 (aws_cloudwatch_log_delivery.cloudfront_access below), which this check does not read; it looks only for the legacy logging_config block.
  # checkov:skip=CKV2_AWS_47:Risk-accepted (POAM-007/008). A WAF is intentionally declined for this system (SC-7/SC-5 met via the CloudFront + API Gateway managed interfaces, Shield Standard, and throttling); there is also no Java/Log4j runtime in scope, so the Log4j AMR rule is moot.
  # checkov:skip=CKV_AWS_374:Risk-accepted, DEC-030. This is a public personal website intended to be reachable from every geography; no control requires geo-blocking. The finding is true; geo-blocking is declined by design.
  enabled             = true
  is_ipv6_enabled     = true
  comment             = ""
  default_root_object = "index.html"
  http_version        = "http2"
  price_class         = "PriceClass_100"
  aliases             = ["www.${var.domain_name}", var.domain_name]

  # Private S3 origin (static site), reached through the OAC above.
  origin {
    origin_id                = "S3-${var.domain_name}"
    domain_name              = "${var.domain_name}.s3.${var.aws_region}.amazonaws.com"
    origin_access_control_id = aws_cloudfront_origin_access_control.website.id
    connection_attempts      = 3
    connection_timeout       = 10
  }

  # Silk Reeling API Gateway origin (the app's API behind /silk-reeling/api/*).
  origin {
    origin_id           = "apigw-silk-reeling"
    domain_name         = local.silk_reeling_api_origin_domain
    connection_attempts = 3
    connection_timeout  = 10
    custom_origin_config {
      http_port                = 80
      https_port               = 443
      origin_protocol_policy   = "https-only"
      origin_ssl_protocols     = ["TLSv1.2"]
      origin_read_timeout      = 30
      origin_keepalive_timeout = 5
    }
  }

  # Static site: cache normally, redirect to HTTPS, and add the security headers
  # (HSTS, CSP, frame/content-type/referrer/XSS) at the edge.
  default_cache_behavior {
    target_origin_id           = "S3-${var.domain_name}"
    response_headers_policy_id = aws_cloudfront_response_headers_policy.website.id
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["HEAD", "DELETE", "POST", "GET", "OPTIONS", "PUT", "PATCH"]
    cached_methods             = ["HEAD", "GET"]
    compress                   = true
    min_ttl                    = 0
    default_ttl                = 3600
    max_ttl                    = 86400
    forwarded_values {
      query_string = false
      cookies {
        forward = "none"
      }
    }
    function_association {
      event_type   = "viewer-request"
      function_arn = aws_cloudfront_function.directory_index.arn
    }
  }

  # App API: no caching, forward everything except Host (so the JWT authorizer
  # sees the Authorization header), strip the /silk-reeling prefix at the edge
  # (/silk-reeling/api/x reaches the gateway as /api/x), and add the app's
  # security headers. Listed first: CloudFront matches ordered behaviors in order.
  ordered_cache_behavior {
    path_pattern               = "/silk-reeling/api/*"
    target_origin_id           = "apigw-silk-reeling"
    response_headers_policy_id = aws_cloudfront_response_headers_policy.silk_reeling.id
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["HEAD", "DELETE", "POST", "GET", "OPTIONS", "PUT", "PATCH"]
    cached_methods             = ["HEAD", "GET"]
    compress                   = true
    cache_policy_id            = data.aws_cloudfront_cache_policy.caching_disabled.id
    origin_request_policy_id   = data.aws_cloudfront_origin_request_policy.all_viewer_except_host.id
    function_association {
      event_type   = "viewer-request"
      function_arn = data.aws_cloudfront_function.strip_prefix.arn
    }
  }

  # App pages: the static bundle the deploy publishes under silk-reeling/ in the
  # site bucket (data/apps.json `static`). Read-only methods, cached like the
  # site (index.html carries no-cache, hashed assets are immutable), directory
  # URLs resolved by the same function as the site so /silk-reeling/ (the
  # Cognito callback) serves index.html, and the app's own security headers.
  ordered_cache_behavior {
    path_pattern               = "/silk-reeling/*"
    target_origin_id           = "S3-${var.domain_name}"
    response_headers_policy_id = aws_cloudfront_response_headers_policy.silk_reeling.id
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["HEAD", "GET", "OPTIONS"]
    cached_methods             = ["HEAD", "GET"]
    compress                   = true
    min_ttl                    = 0
    default_ttl                = 3600
    max_ttl                    = 86400
    forwarded_values {
      query_string = false
      cookies {
        forward = "none"
      }
    }
    function_association {
      event_type   = "viewer-request"
      function_arn = aws_cloudfront_function.directory_index.arn
    }
  }

  # Public JSON and the other published evidence (FRC-CSO-JSN): cached like
  # the site, read-only, with the CORS policy above.
  ordered_cache_behavior {
    path_pattern               = "/.well-known/*"
    target_origin_id           = "S3-${var.domain_name}"
    response_headers_policy_id = aws_cloudfront_response_headers_policy.public_json.id
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["HEAD", "GET"]
    cached_methods             = ["HEAD", "GET"]
    compress                   = true
    min_ttl                    = 0
    default_ttl                = 3600
    max_ttl                    = 86400
    forwarded_values {
      query_string = false
      cookies {
        forward = "none"
      }
    }
    function_association {
      event_type   = "viewer-request"
      function_arn = aws_cloudfront_function.directory_index.arn
    }
  }

  # Serve the styled 404 page. S3-via-OAC returns 403 for a missing object, so
  # both 403 and 404 map to /404.html with a real 404 status. Short error cache
  # so a fixed/added page propagates quickly.
  custom_error_response {
    error_code            = 403
    response_code         = 404
    response_page_path    = "/404.html"
    error_caching_min_ttl = 10
  }
  custom_error_response {
    error_code            = 404
    response_code         = 404
    response_page_path    = "/404.html"
    error_caching_min_ttl = 10
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    acm_certificate_arn      = data.aws_acm_certificate.website.arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }

  # Tag-only change: CloudFront tags are set through TagResource, separate from
  # the distribution config, so updating them never redeploys the distribution.
  tags = merge(local.bootstrap_tags, local.bootstrap_cls.public_edge, {
    Name            = "${var.domain_name}-cdn"
    Environment     = var.deploy_environment
    ComplianceScope = "Section508"
  })

  # The distribution serves the entire site and the app. It must never be
  # replaced or destroyed by a plan; changes are made in place and reviewed.
  lifecycle {
    prevent_destroy = true
  }
}

# The Silk Reeling API origin is looked up by name rather than supplied at apply
# time, so the stack needs no local tfvars and CI can plan it (the hostname is
# already public: it is in the published inventory). The API itself belongs to
# the per-deploy stack in infrastructure/.
data "aws_apigatewayv2_apis" "silk_reeling" {
  name          = "${local.domain_dashed}-silk-reeling"
  protocol_type = "HTTP"
}

data "aws_apigatewayv2_api" "silk_reeling" {
  api_id = one(data.aws_apigatewayv2_apis.silk_reeling.ids)
}

locals {
  silk_reeling_api_origin_domain = trimprefix(data.aws_apigatewayv2_api.silk_reeling.api_endpoint, "https://")
  # The app's Cognito Hosted UI domain, named by the per-deploy stack
  # (local.silk_name in ../silk-reeling.tf).
  silk_reeling_cognito_domain = "${local.domain_dashed}-silk-reeling.auth.${var.aws_region}.amazoncognito.com"
  # The MediaPipe runtime the app bundle loads, at the version the bundle pins.
  # During a version bump both the current and the next version are allowed, so
  # the policy can be applied before the app ships; drop the old one after.
  silk_reeling_mediapipe_versions = ["0.10.34", "1.1.1"]
  silk_reeling_mediapipe = join(" ", [
    for v in local.silk_reeling_mediapipe_versions :
    "https://cdn.jsdelivr.net/npm/@mediapipe/tasks-vision@${v}/"
  ])
}

# CloudFront access logs (CKV_AWS_86), through CloudFront's standard logging v2:
# a delivery source on the distribution, a destination in the logs bucket's
# cloudfront/ prefix, and the delivery between them. The legacy logging_config
# block would need ACLs on the logs bucket, which has them disabled
# (BucketOwnerEnforced). The calls must be made in us-east-1; the bucket is in
# the primary region. The bucket policy statement CloudFrontStandardLogDelivery
# (../logging.tf) already lets delivery.logs.amazonaws.com write to cloudfront/*
# for this account. Logs are kept 400 days by that bucket's lifecycle rule.
resource "aws_cloudwatch_log_delivery_source" "cloudfront_access" {
  provider     = aws.us_east_1
  name         = "${local.domain_dashed}-cloudfront-access"
  log_type     = "ACCESS_LOGS"
  resource_arn = aws_cloudfront_distribution.website.arn
}

resource "aws_cloudwatch_log_delivery_destination" "cloudfront_access" {
  provider      = aws.us_east_1
  name          = "${local.domain_dashed}-cloudfront-access-s3"
  output_format = "json"

  delivery_destination_configuration {
    destination_resource_arn = "arn:aws:s3:::${local.domain_dashed}-logs/cloudfront"
  }
}

resource "aws_cloudwatch_log_delivery" "cloudfront_access" {
  provider                 = aws.us_east_1
  delivery_source_name     = aws_cloudwatch_log_delivery_source.cloudfront_access.name
  delivery_destination_arn = aws_cloudwatch_log_delivery_destination.cloudfront_access.arn
}
