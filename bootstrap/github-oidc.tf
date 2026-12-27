# Keyless login: GitHub issues a short-lived token per job and AWS swaps it for
# temporary credentials. There is no AWS access key to leak.

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

data "aws_iam_policy_document" "trust" {
  for_each = {
    # Pull requests in this repo. Never add this subject to the deploy role.
    plan = ["${var.oidc_sub_prefix}:pull_request"]
    # Only workflows running on main.
    deploy = ["${var.oidc_sub_prefix}:ref:refs/heads/main"]
  }

  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = each.value
    }
  }
}

# --- Plan role: read-only, used by pull requests ------------------------------

resource "aws_iam_role" "plan" {
  name                 = "gha-${var.project}-plan"
  assume_role_policy   = data.aws_iam_policy_document.trust["plan"].json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "plan_readonly" {
  role       = aws_iam_role.plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

data "aws_iam_policy_document" "plan_deny" {
  statement {
    sid       = "NeverReadSecretValues"
    effect    = "Deny"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "plan_deny" {
  name   = "deny-secret-values"
  role   = aws_iam_role.plan.id
  policy = data.aws_iam_policy_document.plan_deny.json
}

# --- Permissions boundary -------------------------------------------------------
# The ceiling for every role the pipeline creates. Even if a bad change gives a
# container role admin rights, it can never do more than this.

data "aws_iam_policy_document" "boundary" {
  # checkov:skip=CKV_AWS_356:ecr:GetAuthorizationToken only supports "*" as resource
  statement {
    sid       = "EcrLogin"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid = "PullProjectImages"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
    ]
    resources = ["arn:aws:ecr:${var.region}:${local.account_id}:repository/${var.project}*"]
  }

  statement {
    sid       = "WriteProjectLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["arn:aws:logs:${var.region}:${local.account_id}:log-group:/${var.project}/*"]
  }

  statement {
    sid     = "ReadProjectSecrets"
    actions = ["secretsmanager:GetSecretValue"]
    resources = [
      "arn:aws:secretsmanager:${var.region}:${local.account_id}:secret:${var.project}/*",
      # Names that RDS gives to the master passwords it manages.
      "arn:aws:secretsmanager:${var.region}:${local.account_id}:secret:rds!*",
    ]
  }
}

resource "aws_iam_policy" "boundary" {
  name   = "gha-${var.project}-boundary"
  policy = data.aws_iam_policy_document.boundary.json
}

# --- Deploy role: used only by workflows on main ----------------------------------

resource "aws_iam_role" "deploy" {
  name                 = "gha-${var.project}-deploy"
  assume_role_policy   = data.aws_iam_policy_document.trust["deploy"].json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "deploy" {
  # Service-wide on purpose: Terraform needs many calls to build a network.
  # Tighten from CloudTrail once the stack works, and record it in the threat model.
  # checkov:skip=CKV_AWS_109:Role creation is limited by name prefix and permissions boundary
  # checkov:skip=CKV_AWS_111:Accepted for the build weekend; region-locked, see comment above
  # checkov:skip=CKV_AWS_356:Many network create and describe calls only support "*"
  statement {
    sid = "BuildRegionalStack"
    actions = [
      "ec2:*",
      "ecr:*",
      "ecs:*",
      "elasticloadbalancing:*",
      "logs:*",
      "rds:*",
      "secretsmanager:DescribeSecret",
      "secretsmanager:ListSecrets",
      "kms:DescribeKey",
    ]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [var.region]
    }
  }

  # The stack runs on Fargate, so nobody needs to start virtual machines.
  # This also blocks the most common use of stolen credentials: crypto mining.
  statement {
    sid       = "NoVirtualMachines"
    effect    = "Deny"
    actions   = ["ec2:RunInstances", "ec2:RequestSpot*", "ec2:CreateFleet"]
    resources = ["*"]
  }

  statement {
    sid       = "CloudFrontIsGlobal"
    actions   = ["cloudfront:*"]
    resources = ["*"]
  }

  statement {
    sid     = "ManageProjectSecrets"
    actions = ["secretsmanager:*"]
    resources = [
      "arn:aws:secretsmanager:${var.region}:${local.account_id}:secret:${var.project}/*",
      "arn:aws:secretsmanager:${var.region}:${local.account_id}:secret:rds!*",
    ]
  }

  statement {
    sid = "UseTerraformState"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
    ]
    resources = ["${aws_s3_bucket.state.arn}/app/*"]
  }

  statement {
    sid       = "ReleaseStateLock"
    actions   = ["s3:DeleteObject"]
    resources = ["${aws_s3_bucket.state.arn}/app/*.tflock"]
  }

  statement {
    sid       = "ListState"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.state.arn]
  }

  statement {
    sid       = "ReadIam"
    actions   = ["iam:Get*", "iam:List*"]
    resources = ["*"]
  }

  # Can only grant permissions to project roles that carry the boundary.
  statement {
    sid = "GrantOnlyWithinBoundary"
    actions = [
      "iam:CreateRole",
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:PutRolePolicy",
      "iam:DeleteRolePolicy",
    ]
    resources = ["arn:aws:iam::${local.account_id}:role/${var.project}-*"]

    condition {
      test     = "StringEquals"
      variable = "iam:PermissionsBoundary"
      values   = [aws_iam_policy.boundary.arn]
    }
  }

  statement {
    sid = "MaintainProjectRoles"
    actions = [
      "iam:DeleteRole",
      "iam:TagRole",
      "iam:UntagRole",
      "iam:UpdateAssumeRolePolicy",
    ]
    resources = ["arn:aws:iam::${local.account_id}:role/${var.project}-*"]
  }

  statement {
    sid       = "PassRolesToEcsOnly"
    actions   = ["iam:PassRole"]
    resources = ["arn:aws:iam::${local.account_id}:role/${var.project}-*"]

    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ecs-tasks.amazonaws.com"]
    }
  }

  # AWS creates these helper roles the first time you use each service.
  statement {
    sid       = "FirstUseServiceRoles"
    actions   = ["iam:CreateServiceLinkedRole"]
    resources = ["arn:aws:iam::${local.account_id}:role/aws-service-role/*"]

    condition {
      test     = "StringEquals"
      variable = "iam:AWSServiceName"
      values = [
        "ecs.amazonaws.com",
        "elasticloadbalancing.amazonaws.com",
        "rds.amazonaws.com",
        "vpcorigin.cloudfront.amazonaws.com",
      ]
    }
  }
}

resource "aws_iam_policy" "deploy" {
  name   = "gha-${var.project}-deploy"
  policy = data.aws_iam_policy_document.deploy.json
}

resource "aws_iam_role_policy_attachment" "deploy" {
  role       = aws_iam_role.deploy.name
  policy_arn = aws_iam_policy.deploy.arn
}
