# The application stack. Deployed only by the "deploy" workflow, using the
# short-lived deploy role. Run the "destroy" workflow when the demo is over.

terraform {
  required_version = ">= 1.11"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
  }

  # The bucket name contains the account ID, so the workflow passes it in.
  backend "s3" {
    key          = "app/terraform.tfstate"
    region       = "eu-north-1"
    use_lockfile = true
    encrypt      = true
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = var.project
      ManagedBy = "terraform"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  zones        = ["${var.region}a", "${var.region}b"]
  account_id   = data.aws_caller_identity.current.account_id
  boundary_arn = "arn:aws:iam::${local.account_id}:policy/gha-${var.project}-boundary"

  services = {
    api = {
      image       = var.api_image
      port        = 8080
      health_port = 8080
      health_path = "/actuator/health"
      cpu         = 512
      memory      = 1024
      grace       = 240
      environment = {
        DB_URL      = "jdbc:postgresql://${aws_db_instance.this["api"].endpoint}/threatapi?sslmode=require"
        OIDC_ISSUER = "${local.public_url}/realms/threatapi"
      }
      secrets = {
        DB_USER     = "${local.db_secret_arn["api"]}:username::"
        DB_PASSWORD = "${local.db_secret_arn["api"]}:password::"
      }
      secret_arns = [local.db_secret_arn["api"]]
    }

    keycloak = {
      image       = var.keycloak_image
      port        = 8080
      health_port = 9000
      health_path = "/health/ready"
      cpu         = 1024
      memory      = 2048
      grace       = 420
      environment = {
        KC_DB_URL       = "jdbc:postgresql://${aws_db_instance.this["keycloak"].endpoint}/threatapi?sslmode=require"
        KC_HOSTNAME     = local.public_url
        KC_HTTP_ENABLED = "true" # TLS ends at CloudFront, see accepted risk A1
      }
      secrets = {
        KC_DB_USERNAME = "${local.db_secret_arn["keycloak"]}:username::"
        KC_DB_PASSWORD = "${local.db_secret_arn["keycloak"]}:password::"
        ALICE_PASSWORD = "${aws_secretsmanager_secret.demo_users.arn}:alice::"
        BOB_PASSWORD   = "${aws_secretsmanager_secret.demo_users.arn}:bob::"
        ADMIN_PASSWORD = "${aws_secretsmanager_secret.demo_users.arn}:admin::"
      }
      secret_arns = [local.db_secret_arn["keycloak"], aws_secretsmanager_secret.demo_users.arn]
    }
  }

  public_url    = "https://${aws_cloudfront_distribution.this.domain_name}"
  db_secret_arn = { for name, db in aws_db_instance.this : name => db.master_user_secret[0].secret_arn }
}
