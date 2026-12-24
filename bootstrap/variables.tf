variable "project" {
  description = "Short name used as a prefix for every resource."
  type        = string
  default     = "threatapi"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,19}$", var.project))
    error_message = "Use 3-20 lowercase letters, digits or hyphens, starting with a letter."
  }
}

variable "region" {
  description = "AWS region for the whole project."
  type        = string
  default     = "eu-central-1"
}

variable "alert_email" {
  description = "Where cost alerts go."
  type        = string
}

variable "monthly_budget_usd" {
  description = "Emails are sent at 50% and 100% of this amount."
  type        = string
  default     = "10"
}

variable "oidc_sub_prefix" {
  description = "Exact subject prefix GitHub uses for your repo. See README step 4."
  type        = string

  validation {
    condition     = can(regex("^repo:[^/*:]+/[^/*:]+$", var.oidc_sub_prefix))
    error_message = "Expected repo:OWNER@ID/REPO@ID (or repo:OWNER/REPO for older repos), with no wildcards."
  }
}
