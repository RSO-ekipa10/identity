# Keycloak 26 for Chance, built as an optimized image: the build-time options are baked in, so the server starts
# faster and with less memory. The realm "chance" is imported on the first start. The base image is pinned by tag and
# digest; Dependabot proposes the updates.

# --- build: bake in the build-time options -----------------------------------------------------------------
FROM quay.io/keycloak/keycloak:26.8.2@sha256:3879c623248408de29a5303178b5816c77e8dfef3890c361f8c0bbeaa979ba3b AS build
# update-email is on by default in this version and named anyway, so the image keeps it whatever a later default is:
# the realm's required action UPDATE_EMAIL, which makes a user's address read-only on the profile forms, needs it.
ENV KC_DB=postgres \
    KC_HEALTH_ENABLED=true \
    KC_METRICS_ENABLED=true \
    KC_HTTP_METRICS_HISTOGRAMS_ENABLED=true \
    KC_CACHE=local \
    KC_FEATURES=update-email
RUN /opt/keycloak/bin/kc.sh build

# --- runtime -----------------------------------------------------------------------------------------------
FROM quay.io/keycloak/keycloak:26.8.2@sha256:3879c623248408de29a5303178b5816c77e8dfef3890c361f8c0bbeaa979ba3b
COPY --from=build /opt/keycloak/ /opt/keycloak/
COPY --chown=1000:0 realm/chance-realm.json /opt/keycloak/data/import/chance-realm.json
COPY --chown=1000:0 --chmod=0555 docker-entrypoint.sh /opt/keycloak/bin/docker-entrypoint.sh
# Keycloak reads a theme folder when it runs, so the build stage above does not need it.
COPY --chown=1000:0 themes/ /opt/keycloak/themes/

# TLS stops at the gateway; it passes the original host and scheme on in X-Forwarded-* headers. The metrics options
# repeat the build stage: start --optimized does not apply a build option that differs from what was built.
ENV KC_HTTP_ENABLED=true \
    KC_PROXY_HEADERS=xforwarded \
    KC_METRICS_ENABLED=true \
    KC_HTTP_METRICS_HISTOGRAMS_ENABLED=true \
    KC_CACHE=local

USER 1000
# 8080 serves the realm and its OpenID Connect endpoints; 9000 is the management interface (health and /metrics),
# which stays inside the cluster: not in the Service and not routed by the gateway.
EXPOSE 8080 9000
ENTRYPOINT ["/opt/keycloak/bin/docker-entrypoint.sh"]
CMD ["start", "--optimized", "--import-realm"]
