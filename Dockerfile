FROM gcr.io/distroless/static-debian13:latest AS build

FROM scratch
# needed for version check HTTPS request
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# create the /tmp dir, which is needed for image content cache
WORKDIR /tmp

# dockers_v2 lays the binaries out per-platform in the build context (e.g. linux/arm64/grype)
ARG TARGETPLATFORM
COPY ${TARGETPLATFORM}/grype /

ENTRYPOINT ["/grype"]
