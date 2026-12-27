# public  subnets: containers. They have public IPs for outbound calls only (A2).
# private subnets: load balancer and databases. No route to the internet.

resource "aws_vpc" "this" {
  # checkov:skip=CKV2_AWS_11:Flow logs add cost and nobody reads them in a one-day demo
  cidr_block           = "10.0.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.project }
}

# The default group would allow traffic between everything that uses it.
# Declaring it without rules removes them.
resource "aws_default_security_group" "locked" {
  vpc_id = aws_vpc.this.id
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_subnet" "public" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(aws_vpc.this.cidr_block, 8, count.index)
  availability_zone = local.zones[count.index]
  tags              = { Name = "${var.project}-public-${count.index}" }
}

resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(aws_vpc.this.cidr_block, 8, count.index + 10)
  availability_zone = local.zones[count.index]
  tags              = { Name = "${var.project}-private-${count.index}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# --- Who may talk to whom ------------------------------------------------------
# CloudFront -> load balancer -> containers -> their own database. Nothing else.

data "aws_ec2_managed_prefix_list" "cloudfront" {
  name = "com.amazonaws.global.cloudfront.origin-facing"
}

resource "aws_security_group" "alb" {
  name        = "${var.project}-alb"
  description = "Load balancer: only CloudFront may connect"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_ingress_rule" "alb_from_cloudfront" {
  # checkov:skip=CKV_AWS_260:The source is the CloudFront prefix list, not the internet
  security_group_id = aws_security_group.alb.id
  description       = "HTTP from CloudFront"
  prefix_list_id    = data.aws_ec2_managed_prefix_list.cloudfront.id
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_security_group" "service" {
  # checkov:skip=CKV2_AWS_5:Attached in services.tf; Checkov cannot follow for_each
  for_each    = toset(["api", "keycloak"])
  name        = "${var.project}-${each.key}"
  description = "Container ${each.key}: only the load balancer may connect"
  vpc_id      = aws_vpc.this.id
}

locals {
  service_ports = {
    api             = { service = "api", port = 8080 }
    keycloak        = { service = "keycloak", port = 8080 }
    keycloak_health = { service = "keycloak", port = 9000 }
  }
}

resource "aws_vpc_security_group_egress_rule" "alb_to_service" {
  for_each                     = local.service_ports
  security_group_id            = aws_security_group.alb.id
  description                  = "To ${each.key}"
  referenced_security_group_id = aws_security_group.service[each.value.service].id
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}

resource "aws_vpc_security_group_ingress_rule" "service_from_alb" {
  for_each                     = local.service_ports
  security_group_id            = aws_security_group.service[each.value.service].id
  description                  = "From the load balancer"
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}

# HTTPS out: image pulls, logs, secrets, and the API fetching signing keys.
resource "aws_vpc_security_group_egress_rule" "service_https" {
  for_each          = aws_security_group.service
  security_group_id = each.value.id
  description       = "HTTPS to AWS and CloudFront"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "service_to_db" {
  for_each                     = aws_security_group.service
  security_group_id            = each.value.id
  description                  = "To its own database"
  referenced_security_group_id = aws_security_group.db[each.key].id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_security_group" "db" {
  # checkov:skip=CKV2_AWS_5:Attached in data.tf; Checkov cannot follow for_each
  for_each    = toset(["api", "keycloak"])
  name        = "${var.project}-${each.key}-db"
  description = "Database of ${each.key}: only that service may connect"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_ingress_rule" "db_from_service" {
  for_each                     = aws_security_group.db
  security_group_id            = each.value.id
  description                  = "Postgres from ${each.key}"
  referenced_security_group_id = aws_security_group.service[each.key].id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}
