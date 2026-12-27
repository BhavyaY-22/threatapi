# Keycloak for AWS. The digest is added by scripts/pin-images.sh.

FROM quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165 AS build
ENV KC_DB=postgres KC_HEALTH_ENABLED=true
RUN /opt/keycloak/bin/kc.sh build

FROM quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165
COPY --from=build /opt/keycloak/ /opt/keycloak/
ENV KC_CACHE=local
COPY aws-realm.json /opt/keycloak/data/import/threatapi-realm.json
USER 1000
EXPOSE 8080 9000
# The image has no curl. ECS uses the load balancer's check on port 9000 instead.
HEALTHCHECK --interval=30s --timeout=3s --start-period=120s \
  CMD bash -c '</dev/tcp/127.0.0.1/9000' || exit 1
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
CMD ["start", "--optimized", "--import-realm"]
