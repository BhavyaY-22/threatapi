output "plan_role_arn" {
  value = aws_iam_role.plan.arn
}

output "deploy_role_arn" {
  value = aws_iam_role.deploy.arn
}

output "boundary_arn" {
  description = "Set this as permissions_boundary on every role in the app stack."
  value       = aws_iam_policy.boundary.arn
}

output "state_bucket" {
  description = "Use with key = \"app/terraform.tfstate\" and use_lockfile = true."
  value       = aws_s3_bucket.state.id
}
