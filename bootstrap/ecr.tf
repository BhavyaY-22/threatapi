# Image repositories live here, not in the app stack, because images must be
# pushed before the first deployment and survive a "destroy".

resource "aws_ecr_repository" "service" {
  # checkov:skip=CKV_AWS_136:AES256 is enough here; a customer key adds monthly cost
  for_each             = toset(["api", "keycloak"])
  name                 = "${var.project}/${each.key}"
  image_tag_mutability = "IMMUTABLE" # a pushed tag can never point to another image (T04)
  force_delete         = true

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_lifecycle_policy" "service" {
  for_each   = aws_ecr_repository.service
  repository = each.value.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep only the newest images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 5 }
      action       = { type = "expire" }
    }]
  })
}
