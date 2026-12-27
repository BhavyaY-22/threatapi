# Threat-modelled cloud API

[![ci](https://github.com/BhavyaY-22/threatapi/actions/workflows/ci.yml/badge.svg)](https://github.com/BhavyaY-22/threatapi/actions/workflows/ci.yml)

A small document API where every security control answers a named threat, and
every claim links to evidence.

I started with a [threat model](docs/threat-model.md), built the controls it
asked for, deployed the system to AWS, attacked it through its public address,
and destroyed it again to save cost.

## Start here

| If you have | Read |
|---|---|
| 2 minutes | [One line that would have leaked every document](docs/writeup-idor.md): a bug I planted, and how the pipeline blocked it |
| 5 minutes | [Threat model](docs/threat-model.md): 13 threats, their controls and proof, and the risks I accepted |
| 10 minutes | [The pull request](https://github.com/BhavyaY-22/threatapi/pull/5) with the failing and passing runs |

## Results

- **Live system:** [23 of 23 checks passed](evidence/live-check.txt) against the
  deployed system, including stolen document IDs, forged tokens, path tricks,
  caching and password guessing.
- **Planted vulnerability:** the public Semgrep rules for Java reported nothing.
  My [custom rule](.semgrep/rules/unscoped-document-access.yaml) found the exact
  line, and the merge was blocked.
- **A real finding:** the pipeline also blocked my own container image, because of
  [19 high-severity findings](evidence/trivy-base-image-before.txt) in its base
  packages. I fixed the cause instead of suppressing them.

## Architecture

```mermaid
flowchart LR
    user([User]) -->|HTTPS| cf["CloudFront<br/>allow list, private data never cached"]
    cf -->|private link| alb["Internal load balancer"]
    alb --> api["Document API<br/>Spring Boot"]
    alb --> kc["Keycloak<br/>login"]
    api --> db1[("API database")]
    kc --> db2[("Keycloak database")]
```

Runs on ECS Fargate and RDS Postgres, all defined in Terraform. The threat model
has the detailed data-flow diagram with trust boundaries.

## Decisions I can defend

| Decision | Reason |
|---|---|
| Another user's document returns 404, not 403 | A 403 would confirm that it exists |
| Admins can delete documents but not read them | A stolen admin account exposes less |
| The load balancer has no public address | Nobody can bypass CloudFront |
| Two databases | A compromised API cannot reach the user accounts |
| The API's code has an AWS role without permissions | A compromised container gains nothing in AWS |
| No AWS keys in GitHub | Pull requests get a read-only role, only `main` can deploy |

## Pipeline

| Check | Blocks a merge when |
|---|---|
| Tests | One of 24 security tests fails, each named after its threat |
| Semgrep | A document is read without an owner check, or a public rule matches |
| Trivy | A secret is committed, or the API image has a fixable high or critical vulnerability |
| Checkov | Terraform, Dockerfiles or workflows break a rule without a written reason |
| Conftest | [My own policies](policy) fail: public databases, wildcard permissions, cached private paths, unpinned actions or images |

## Known limits

This is a demo with made-up data. It has no web application firewall, one
database zone, and plain HTTP on the private links inside AWS. The threat model
lists every accepted risk and what production would do instead.

## Repository

| Folder | Content |
|---|---|
| `api` | Spring Boot API and security tests ([run it locally](api/README.md)) |
| `keycloak` | Login realms and image |
| `infra` | Terraform for the application |
| `bootstrap` | Terraform for the state bucket, GitHub roles and image registries |
| `policy`, `.semgrep` | My policies and rules, with their own tests |
| `evidence` | Output saved from real runs |
