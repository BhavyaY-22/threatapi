# Document API

Spring Boot, Postgres and Keycloak. Threat IDs (T01, T07 and so on) in the code
and test names refer to `docs/threat-model.md`.

Needs Java 21, Maven and Docker. Run everything from the repo root.

## Test

    mvn -f api/pom.xml verify

Starts its own temporary Postgres in Docker.

## Run locally

    bash scripts/local-setup.sh
    docker compose up -d
    mvn -f api/pom.xml spring-boot:run -Dspring-boot.run.profiles=local

Then, in a second terminal:

    bash scripts/demo.sh

## Stop and delete all local data

    docker compose down -v
