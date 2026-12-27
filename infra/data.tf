# T09: two separate databases, so a compromised API cannot reach the identities
# in Keycloak. RDS creates each password itself and stores it in Secrets Manager,
# so no database password ever reaches Terraform or its state (T08).

resource "aws_db_subnet_group" "this" {
  name       = var.project
  subnet_ids = aws_subnet.private[*].id
}

resource "aws_db_parameter_group" "this" {
  name   = "${var.project}-postgres17"
  family = "postgres17"

  # Refuse any connection that is not encrypted.
  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
}

resource "aws_db_instance" "this" {
  # checkov:skip=CKV_AWS_157:One zone is enough for a demo (A6)
  # checkov:skip=CKV_AWS_293:Must be easy to destroy after the demo (A6)
  # checkov:skip=CKV_AWS_118:Enhanced monitoring is not needed for a one-day demo
  # checkov:skip=CKV_AWS_353:Performance Insights is not needed for a one-day demo
  # checkov:skip=CKV_AWS_129:Database logs are not used in this demo
  # checkov:skip=CKV2_AWS_30:Query logging could write document content to the logs (T08)
  # checkov:skip=CKV_AWS_161:The apps use rotating passwords from Secrets Manager
  # checkov:skip=CKV2_AWS_60:Snapshots are not kept in this demo
  # checkov:skip=CKV_AWS_133:Demo data is made up, so backups are off (A6)
  for_each = toset(["api", "keycloak"])

  identifier     = "${var.project}-${each.key}"
  engine         = "postgres"
  engine_version = "17"
  instance_class = "db.t4g.micro"

  allocated_storage = 20
  storage_type      = "gp3"
  storage_encrypted = true

  db_name                     = "threatapi"
  username                    = "threatapi"
  manage_master_user_password = true

  db_subnet_group_name   = aws_db_subnet_group.this.name
  parameter_group_name   = aws_db_parameter_group.this.name
  vpc_security_group_ids = [aws_security_group.db[each.key].id]
  publicly_accessible    = false

  auto_minor_version_upgrade = true
  backup_retention_period    = 0
  skip_final_snapshot        = true
  apply_immediately          = true
}

# Passwords for the made-up demo users. "ephemeral" and "_wo" (write-only) mean
# Terraform hands the values to Secrets Manager without saving them in its state.
ephemeral "random_password" "demo_user" {
  for_each = toset(["alice", "bob", "admin"])
  length   = 24
  special  = false
}

resource "aws_secretsmanager_secret" "demo_users" {
  # checkov:skip=CKV_AWS_149:The AWS-managed key is enough here; a customer key adds monthly cost
  # checkov:skip=CKV2_AWS_57:Demo users exist for one day
  name                    = "${var.project}/demo-users"
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "demo_users" {
  secret_id                = aws_secretsmanager_secret.demo_users.id
  secret_string_wo         = jsonencode({ for name, p in ephemeral.random_password.demo_user : name => p.result })
  secret_string_wo_version = 1
}
