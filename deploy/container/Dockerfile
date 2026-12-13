# Supply a locally built, architecture-matching CGO=0 release artifact.
# Scratch has no shell, package manager or CA bundle; LASA makes no outbound calls.
FROM scratch
ARG LASA_BINARY=bin/lasa
COPY --chmod=0755 ${LASA_BINARY} /lasa
USER 65532:65532
HEALTHCHECK NONE
ENTRYPOINT ["/lasa"]
CMD ["scan", "--profile", "container", "--format", "json"]
