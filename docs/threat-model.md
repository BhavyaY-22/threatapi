# Threat model

| | |
|---|---|
| System | Document API: users store and read their own documents |
| Method | STRIDE, applied to each element and data flow |
| Status | Draft, written before the code. Updated when a control is proven |
| Last reviewed | 2026-12-27 |

## What we are protecting

1. **Documents**: only the owner may read them.
2. **Identities**: Keycloak accounts and access tokens.
3. **AWS access**: the roles that can change the infrastructure.
4. **The audit trail**: who created or deleted what, and when.

## Who can do what

| Action | Anonymous | User | Admin |
|---|---|---|---|
| Create a document | no | yes | yes |
| List and read documents | no | own only | own only |
| Delete a document | no | no | any |

Admins can delete any document but cannot read other people's. Moderation does
not need read access, so a stolen admin account exposes less.

## Data-flow diagram

Dashed boxes are trust boundaries. Data crossing one is not trusted until checked.

```mermaid
flowchart LR
    user([User or attacker])
    dev([Developer])

    subgraph GH["TB4: GitHub"]
        repo["Repository"]
        ci["Actions pipeline"]
    end

    subgraph AWS["TB1: AWS account"]
        cf["CloudFront"]
        ecr[("ECR images")]
        sm[("Secrets Manager")]
        logs[("CloudWatch logs")]
        iam["IAM roles"]

        subgraph VPC["TB2: VPC"]
            alb["Internal load balancer"]
            api["Document API"]
            kc["Keycloak"]

            subgraph DATA["TB3: Private subnets"]
                db[("API database")]
                kdb[("Keycloak database")]
            end
        end
    end

    user -->|"F1 HTTPS: login, token, API calls"| cf
    cf -->|"F2 HTTP over private link"| alb
    alb -->|"F3 /api"| api
    alb -->|"F4 login"| kc
    api -->|"F5 HTTPS: fetch signing keys"| cf
    api -->|"F6 SQL over TLS"| db
    kc -->|"F7 SQL over TLS"| kdb
    sm -->|"F8 secrets at start"| api
    sm -->|"F8 secrets at start"| kc
    api -->|"F9 audit events"| logs
    dev -->|"F10 pull request"| repo
    repo --> ci
    ci -->|"F11 push image"| ecr
    ci -->|"F12 temporary login"| iam

    classDef boundary fill:none,stroke-dasharray:5 5
    class GH,AWS,VPC,DATA boundary
```

| Boundary | Between | Main question |
|---|---|---|
| TB1 | Internet and CloudFront | Is this request from who it claims? |
| TB2 | CloudFront and the VPC | Can anyone get in without going through CloudFront? |
| TB3 | Application and database | Can only the right service connect to each database, over TLS? |
| TB4 | GitHub and AWS | Can unreviewed code change the infrastructure? |

## Threats and controls

Risk is likelihood combined with impact, **before** controls.
A control counts as **Proven** only when the evidence exists in this repo.

| ID | STRIDE | Threat | Where | Risk | Control | Evidence | Status |
|---|---|---|---|---|---|---|---|
| T01 | Spoofing | Attacker uses a forged or expired token, or one issued for another app | F1, F3 | High | API checks signature, issuer, audience and expiry on every request | Integration tests, one per check | **Proven** |
| T02 | Spoofing | Attacker guesses passwords or reaches the Keycloak admin console | F1, F4 | High | Brute-force lockout; no self-registration; no password grant for any client; an allow list at the edge makes `/admin` and the `master` realm unreachable, including through `..` tricks; no admin account exists | `keycloak/aws-realm.json`; `infra/allow-list.js`; `scripts/live-check.sh` | Partly built |
| T03 | Tampering | Crafted input changes data it should not: SQL injection, or setting `ownerId` in the request body | F3, F6 | High | Parameterised queries only; request objects have no owner field; owner comes from the token | Semgrep; integration test that sends `ownerId` | **Proven** |
| T04 | Tampering | A hijacked GitHub Action, base image or library runs attacker code. This happened to Trivy's own action in March 2026 (CVE-2026-33634) | F11 | High | Actions pinned to commit SHA; images pinned to digest; dependencies scanned | Conftest rule on workflows and Dockerfile; Trivy report | **Proven** |
| T05 | Tampering | Unreviewed code in a pull request changes the infrastructure | F10, F12 | High | No stored AWS keys; pull requests get a read-only role; only `main` can use the deploy role; `main` is protected | `evidence/oidc-login.txt` | **Proven** |
| T06 | Repudiation | A user denies deleting a document | F9 | Medium | Structured audit event with user ID, action, document ID, result and request ID; container role can write logs but not delete them | Test that a delete writes one audit event | **Proven** |
| T07 | Information disclosure | User B reads user A's document by changing the ID (broken object-level authorization) | F3 | **Critical** | Every lookup is scoped to the owner; a document you do not own returns 404 | Custom Semgrep rule; two-user integration test; [planted-bug pull request](https://github.com/BhavyaY-22/threatapi/pull/5) | **Proven** |
| T08 | Information disclosure | Secrets leak through Git, Terraform state, image layers or logs | F8, F10 | High | Secrets Manager, injected at start; RDS manages its own passwords; demo passwords use write-only arguments, so no password is in the Terraform state; tokens never logged | GitHub push protection; Trivy secret scan; Conftest rule on database passwords | Partly built |
| T09 | Information disclosure | Database is reachable from the internet, or its traffic is readable | F6, F7 | High | A separate database per service in private subnets; each accepts only its own service; TLS enforced; storage encrypted | `policy/infra.rego`; Checkov | Partly built |
| T10 | Denial of service | Oversized or very frequent requests exhaust the service or run up cost | F1 | Medium | Request size limit; page size capped at 50; fixed task count, no autoscaling; cost alert | Tests for size and page limits | **Proven** |
| T11 | Elevation of privilege | A normal user performs an admin action | F3 | High | Everything is denied by default; delete requires the admin role from the signed token | Test that a user gets 403 on delete | **Proven** |
| T12 | Elevation of privilege | A compromised container is used to reach the rest of the AWS account | F8 | High | Non-root container; the code in it has a role without permissions; a separate start-up role per service; no wildcards; permissions boundary caps every role | `policy/infra.rego`; boundary in `bootstrap/github-oidc.tf` | Partly built |
| T13 | Tampering, Information disclosure | CloudFront caches a private response and serves it to someone else (cache deception), or an attacker gets a harmful response stored for other users (cache poisoning) | F1, F2 | High | Caching disabled for `/api` and login paths; only static login assets are cached; API sends `Cache-Control: no-store`; Keycloak uses a fixed hostname and ignores the one in the request | Integration test for the header; `policy/infra.rego`; `scripts/live-check.sh` | Partly built |

### Why 404 and not 403 for T07

A 403 confirms that the document exists. A 404 looks the same whether the
document is missing or belongs to someone else. Delete returns 403 to normal
users (T11) because that check depends only on their role, so it reveals nothing.

### Why T13 matters even with T07 fixed

The ownership check runs in the API. If CloudFront answers from its cache, the
request never reaches the API, so the check never runs.

## Accepted risks

| ID | Risk | Why it is accepted here | What production would do |
|---|---|---|---|
| A1 | Traffic between CloudFront, load balancer and containers is HTTP | It stays on private links; a certificate needs a domain | TLS all the way to the container |
| A2 | Containers have public IP addresses for outbound access | Avoids the hourly cost of a NAT gateway; security groups block all inbound traffic except from the load balancer | Private subnets with NAT or VPC endpoints |
| A3 | The deploy role has broad network and database rights | One region, no virtual machines, and every role it creates is capped by the boundary | Narrow it using CloudTrail history |
| A4 | A stolen token works until it expires, even after logout | Five-minute lifetime | Token revocation checks for sensitive actions |
| A5 | No web application firewall | Cost and time; size and page limits reduce the impact | WAF with rate limiting |
| A6 | One zone, no backups, no deletion protection | Demo environment, destroyed after recording | Multi-zone with tested backups |
| A7 | One person writes and merges all changes | Solo project; automated checks are the reviewer | Mandatory second reviewer |
| A8 | Known vulnerabilities in Keycloak's own libraries are reported but do not block | Only a new Keycloak release can fix them | Follow Keycloak releases closely and patch within a set time |
| A9 | The services encrypt database traffic but do not verify the server certificate | Both ends are in our own private network | `sslmode=verify-full` with the RDS certificate bundle |
| A10 | The services use the owner account of their database | Each has its own database, so the damage stays inside it | A migration account and a restricted runtime account |

## Assumptions

- AWS, GitHub and Keycloak themselves are not compromised.
- The developer's laptop and accounts are protected with MFA.
- All data is made up. No real personal data is stored.

## Known limits

- The Semgrep rule for T07 enforces a naming convention. It can miss a new query
  that ignores ownership in another way, which is why the two-user test exists too.
- This model covers one release. Any new endpoint, role or data flow needs a review.
