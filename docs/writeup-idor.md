# One line that would have leaked every document

*How I planted a broken object-level authorization bug in my own API, what the
pipeline did about it, and what the fix does not cover.*

Pull request with the failing and passing runs: https://github.com/BhavyaY-22/threatapi/pull/5

## The bug

Every document belongs to one user. This is the correct lookup:

```java
return documents.findByIdAndOwnerId(id, ownerId);
```

I changed it to this:

```java
return documents.findById(id);
```

It compiles, the owner still sees her documents, and it looks reasonable in a
review. But any logged-in user can now read any document whose ID they learn.
This is threat **T07** in the [threat model](threat-model.md), known as IDOR or
broken object-level authorization (CWE-639, OWASP API1:2023).

## The attack

Alice creates a document. Bob logs in with his own valid account and requests it
by its ID:

| | Bob's request for Alice's document |
|---|---|
| Correct code | `404 Not Found` |
| With the bug | `200 OK`, including the content |

Nothing is wrong with Bob's token, so authentication cannot stop this. IDs are
random UUIDs, which makes them hard to guess, but IDs leak through links, logs
and screenshots. They are not a permission check.

Full output: [`idor-exploit-before.txt`](../evidence/idor-exploit-before.txt)

## How it was caught

Two independent checks failed, and the merge was blocked:

1. **A custom Semgrep rule** reported the exact line and named the safe method.
2. **Integration tests** made the real request as Bob, and as an admin, and got a
   200 where they expected a 404.

The public Semgrep rules for Java, at the version this pipeline uses, reported
**nothing** for the same code. That is not a flaw in those rules. `findById` is
normal Spring code, and no generic tool can know that documents have owners in
this application. [My rule](../.semgrep/rules/unscoped-document-access.yaml)
adds that knowledge.

## The fix

Ownership is part of the database query, so a document that belongs to someone
else is never loaded. The answer is 404 rather than 403, because a 403 would
confirm that the document exists.

## Why keep both checks

| | Semgrep rule | Integration test |
|---|---|---|
| Finds the bug in | Any code it scans, tested or not | Only the paths a test covers |
| Can be fooled by | A new query style the rule does not know | Nothing on that path, it checks real behaviour |
| Tells you | The line and the fix | That data really leaks |

## What this does not prove

- The rule enforces a convention for one entity. A second entity needs its own
  rule, and native SQL would get past this one.
- A caller could pass the wrong `ownerId`. Only the tests would notice.
- I planted this bug, so I knew what to look for. It shows that the guardrail
  works for this bug class, not that the API has no other flaws.

## What I would do next

Move the owner check below the application, using Postgres row-level security.
Then a forgotten filter returns no rows instead of someone else's.
