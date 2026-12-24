# Threat-modelled cloud API

Work in progress. Setup steps below; the project write-up replaces this later.

Commands are for macOS, Linux or WSL. Run them from the repo root.

## 1. Install the tools

macOS:

    brew install gh awscli jq semgrep trivy checkov conftest
    brew install hashicorp/tap/terraform
    brew install --cask temurin@21 docker-desktop

Then check everything, including that Docker is running:

    bash scripts/check-tools.sh

## 2. Secure the AWS account

In the AWS console:

1. Turn on MFA for the root user. Do not create root access keys.
2. Create an IAM user `admin-you` with console access, the
   `AdministratorAccess` policy and its own MFA. Do not create access keys.
3. Sign out of root and use `admin-you` from now on.

If you are on the AWS Free plan, do not set up AWS Organizations.

## 3. Create the repo

    git init -b main
    git add .
    git status
    git commit -m "Bootstrap: state bucket, budget, keyless GitHub login"
    gh auth login
    gh repo create threatapi --public --source=. --remote=origin

`git status` must not list any `.tfvars` or `.tfstate` files.

Do not push yet. The first push runs the login test, which needs steps 4-6.

## 4. Get the repo's OIDC subject prefix

    gh api repos/{owner}/{repo}/actions/oidc/customization/sub --jq .sub_claim_prefix

New repos include numeric IDs: `repo:OWNER@123/REPO@456`. Copy the whole value:

    cp bootstrap/terraform.tfvars.example bootstrap/terraform.tfvars

Then edit `bootstrap/terraform.tfvars` with your email and that prefix.

## 5. Run the bootstrap

Sign in through the browser (needs a current AWS CLI v2), then hand the
temporary credentials to Terraform:

    aws login
    eval "$(aws configure export-credentials --format env)"
    export AWS_REGION=eu-central-1
    aws sts get-caller-identity

That should show `admin-you`, not root. Then:

    cd bootstrap
    terraform init
    terraform validate
    terraform plan -out=bootstrap.tfplan
    terraform apply bootstrap.tfplan
    cd ..

Read the plan before applying: it should only add, never change or destroy.
Keep `bootstrap/terraform.tfstate`; it is local and git-ignored.

## 6. Connect GitHub

    terraform -chdir=bootstrap output -raw plan_role_arn   | gh secret set AWS_PLAN_ROLE_ARN
    terraform -chdir=bootstrap output -raw deploy_role_arn | gh secret set AWS_DEPLOY_ROLE_ARN

    git add bootstrap/.terraform.lock.hcl
    git commit -m "Lock provider versions"
    git push -u origin main
    gh api -X POST repos/{owner}/{repo}/rulesets --input .github/ruleset.json

If the push is refused over the workflow file, run `gh auth refresh -s workflow`
and push again.

## 7. Prove it works

The push to main should pass with `plan role: no, deploy role: yes`.
Then open a pull request:

    git switch -c test/oidc
    git commit --allow-empty -m "Test pull request login"
    git push -u origin test/oidc
    gh pr create --fill
    gh pr checks --watch

This run should pass with `plan role: yes, deploy role: no`.
Screenshot both runs for `/evidence`.
