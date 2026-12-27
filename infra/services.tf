resource "aws_ecs_cluster" "this" {
  # checkov:skip=CKV_AWS_65:Container Insights adds cost and is not needed for a one-day demo
  name = var.project
}

resource "aws_cloudwatch_log_group" "service" {
  # checkov:skip=CKV_AWS_158:CloudWatch encrypts by default; a customer key adds monthly cost
  # checkov:skip=CKV_AWS_338:30 days is enough for a demo
  for_each          = toset(["api", "keycloak"])
  name              = "/${var.project}/${each.key}"
  retention_in_days = 30
}

# --- T12: two roles per service, each with only what it needs -------------------
# "execution" is used by ECS to start the container: pull image, read secrets.
# "task" is what the code inside the container gets: nothing at all.

data "aws_iam_policy_document" "ecs_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "task" {
  for_each             = toset(["api", "keycloak"])
  name                 = "${var.project}-${each.key}-task"
  assume_role_policy   = data.aws_iam_policy_document.ecs_trust.json
  permissions_boundary = local.boundary_arn
}

resource "aws_iam_role" "execution" {
  for_each             = toset(["api", "keycloak"])
  name                 = "${var.project}-${each.key}-execution"
  assume_role_policy   = data.aws_iam_policy_document.ecs_trust.json
  permissions_boundary = local.boundary_arn
}

data "aws_iam_policy_document" "start_container" {
  # checkov:skip=CKV_AWS_356:ecr:GetAuthorizationToken only supports "*" as resource
  for_each = toset(["api", "keycloak"])

  statement {
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  statement {
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
    ]
    resources = ["arn:aws:ecr:${var.region}:${local.account_id}:repository/${var.project}/${each.key}"]
  }
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["arn:aws:logs:${var.region}:${local.account_id}:log-group:/${var.project}/${each.key}:*"]
  }
}

resource "aws_iam_role_policy" "start_container" {
  for_each = aws_iam_role.execution
  name     = "start-container"
  role     = each.value.id
  policy   = data.aws_iam_policy_document.start_container[each.key].json
}

data "aws_iam_policy_document" "read_secrets" {
  for_each = local.services
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = each.value.secret_arns
  }
}

resource "aws_iam_role_policy" "read_secrets" {
  for_each = aws_iam_role.execution
  name     = "read-own-secrets"
  role     = each.value.id
  policy   = data.aws_iam_policy_document.read_secrets[each.key].json
}

# --- Containers -----------------------------------------------------------------

resource "aws_ecs_task_definition" "this" {
  # checkov:skip=CKV_AWS_336:Tomcat and Keycloak write temporary files; the user is not root
  for_each                 = local.services
  family                   = "${var.project}-${each.key}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = each.value.cpu
  memory                   = each.value.memory
  execution_role_arn       = aws_iam_role.execution[each.key].arn
  task_role_arn            = aws_iam_role.task[each.key].arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }

  container_definitions = jsonencode([{
    name         = each.key
    image        = each.value.image
    essential    = true
    portMappings = [for port in distinct([each.value.port, each.value.health_port]) : { containerPort = port, protocol = "tcp" }]
    environment  = [for name, value in each.value.environment : { name = name, value = value }]
    secrets      = [for name, arn in each.value.secrets : { name = name, valueFrom = arn }]

    linuxParameters = {
      capabilities = { drop = ["ALL"] }
    }

    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.service[each.key].name
        awslogs-region        = var.region
        awslogs-stream-prefix = "ecs"
      }
    }
  }])
}

resource "aws_ecs_service" "this" {
  # checkov:skip=CKV_AWS_333:Public IP is for outbound traffic only, inbound is limited to the load balancer (A2)
  for_each                          = local.services
  name                              = each.key
  cluster                           = aws_ecs_cluster.this.id
  task_definition                   = aws_ecs_task_definition.this[each.key].arn
  desired_count                     = 1
  launch_type                       = "FARGATE"
  health_check_grace_period_seconds = each.value.grace

  # The deploy only succeeds if the new containers become healthy.
  wait_for_steady_state = true
  deployment_circuit_breaker {
    enable   = true
    rollback = false
  }

  network_configuration {
    subnets          = aws_subnet.public[*].id
    security_groups  = [aws_security_group.service[each.key].id]
    assign_public_ip = true
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.this[each.key].arn
    container_name   = each.key
    container_port   = each.value.port
  }

  depends_on = [
    aws_iam_role_policy.start_container,
    aws_iam_role_policy.read_secrets,
    aws_lb_listener_rule.this,
    aws_route_table_association.public,
    aws_secretsmanager_secret_version.demo_users,
    aws_vpc_security_group_egress_rule.service_https,
    aws_vpc_security_group_egress_rule.service_to_db,
    aws_vpc_security_group_ingress_rule.db_from_service,
    aws_vpc_security_group_ingress_rule.service_from_alb,
    aws_vpc_security_group_egress_rule.alb_to_service,
  ]
}
