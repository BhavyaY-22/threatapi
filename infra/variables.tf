variable "project" {
  type    = string
  default = "threatapi"
}

variable "region" {
  type    = string
  default = "eu-north-1"
}

variable "api_image" {
  description = "Full image reference, pinned by digest."
  type        = string

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.api_image))
    error_message = "Deploy images by digest, not by tag (T04)."
  }
}

variable "keycloak_image" {
  description = "Full image reference, pinned by digest."
  type        = string

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.keycloak_image))
    error_message = "Deploy images by digest, not by tag (T04)."
  }
}
