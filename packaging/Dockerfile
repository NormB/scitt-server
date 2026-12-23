# The image of scitt-server: the static program of the release archive on a base
# without a shell or a package manager. `scripts/programs.py image` builds it
# from what `scripts/programs.py build scitt-server` made for each platform, so
# nothing is compiled or run here.
#
# The base has the certificate authorities that a witness needs to ask logs, and
# the user 65532.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETARCH
COPY --chmod=u=rwx,go=rx ${TARGETARCH}/bin/ /usr/local/bin/
COPY --chmod=u=rwX,go=rX ${TARGETARCH}/doc/ /usr/share/doc/scitt-server/
# An empty directory each. A new named volume takes its owner from here.
COPY --chown=65532:65532 --chmod=0700 empty/ /var/lib/scitt-server/
COPY --chown=65532:65532 --chmod=0700 empty/ /var/lib/scitt-anchor/
USER 65532:65532
WORKDIR /var/lib/scitt-server
VOLUME /var/lib/scitt-server
EXPOSE 8443
# Needs `--metrics 127.0.0.1:9090`. The first start after 0.1.0, from a backup or after
# `restore` checks the whole log, which takes its time if the log is long.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10m --start-interval=2s CMD ["/usr/local/bin/scitt-health"]
ENTRYPOINT ["/usr/local/bin/scitt-server"]
