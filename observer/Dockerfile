ARG CLAMAV_IMAGE=docker.io/clamav/clamav-debian:1.5.4@sha256:cce3e1a43ae2bb40e11335c52c0e1e98273b12fa3d587e617f63a6907cc4b70b
ARG BUILD_IMAGE=docker.io/library/buildpack-deps:trixie@sha256:086433f3c4cca3435eba355f585f55d593751a35c865745d88ce97e7258e3fc9

FROM ${CLAMAV_IMAGE} AS reference

FROM ${BUILD_IMAGE} AS headers
ARG CLAMAV_VERSION=1.5.4
ARG CLAMAV_SOURCE_SHA256=1af1117a228f1b5bc7fa91a0dabc37848a99e7d25188e9be8043332ce721dfd3
WORKDIR /source
RUN curl --fail --location --silent --show-error --retry 3 --output clamav.tar.gz \
        "https://github.com/Cisco-Talos/clamav/releases/download/clamav-${CLAMAV_VERSION}/clamav-${CLAMAV_VERSION}.tar.gz" \
    && echo "${CLAMAV_SOURCE_SHA256}  clamav.tar.gz" | sha256sum --check --strict \
    && tar --extract --gzip --file clamav.tar.gz --strip-components=1 \
        "clamav-${CLAMAV_VERSION}/libclamav/clamav.h" \
        "clamav-${CLAMAV_VERSION}/clamav-types.h.in" \
        "clamav-${CLAMAV_VERSION}/clamav-version.h.in"
COPY configure-public-headers.sh /source/
RUN mkdir /include && sh configure-public-headers.sh /source /include

FROM ${BUILD_IMAGE} AS observer
COPY --from=reference /usr/lib/libclamav.so.12 /opt/reference/lib/libclamav.so
COPY --from=headers /include /opt/reference/include
COPY clamav-observer.c /build/
RUN cc -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE \
        -I/opt/reference/include \
        -o /build/clamav-observer /build/clamav-observer.c \
        -L/opt/reference/lib -lclamav -Wl,--allow-shlib-undefined

FROM ${CLAMAV_IMAGE}
ARG SEVEN_ZIP_VERSION=25.01+dfsg-1~deb13u2
ARG QPDF_VERSION=12.2.0-1
ARG PYTHON_VERSION=3.13.5-1
ARG OLEFILE_VERSION=0.47-1
ARG LHASA_VERSION=0.4.0-1+b2
ARG UNZIP_VERSION=6.0-29+deb13u1
ARG LIBARCHIVE_VERSION=3.7.4-4+deb13u1
ARG UNAR_VERSION=1.10.8+ds1-9
ARG PERL_ARCHIVE_ZIP_VERSION=1.68-1
ARG LIBZIP_VERSION=1.11.3-2
RUN apt-get update \
    && apt-get install --yes --no-install-recommends "7zip=${SEVEN_ZIP_VERSION}" "qpdf=${QPDF_VERSION}" "python3=${PYTHON_VERSION}" "python3-olefile=${OLEFILE_VERSION}" "lhasa=${LHASA_VERSION}" "unzip=${UNZIP_VERSION}" "libarchive-tools=${LIBARCHIVE_VERSION}" "unar=${UNAR_VERSION}" "libarchive-zip-perl=${PERL_ARCHIVE_ZIP_VERSION}" "ziptool=${LIBZIP_VERSION}" \
    && rm -rf /var/lib/apt/lists/*
LABEL org.opencontainers.image.source="https://github.com/debar-security/debar-clamav-harness" \
      org.opencontainers.image.description="Records what libclamav 1.5.4 reaches and detects, object by object, with the official databases of the pinned clamav/clamav-debian image, and extracts objects independently with 7-Zip, qpdf, Python's email and zipfile packages, its XML parser and decompressors, libbz2, liblzma, olefile, lhasa, unzip, bsdtar, unar, ziptool, Perl's Archive::Zip and readers of TNEF files, of InstallShield setups, of Symbian packages, of ActiveMime and Flash files, of BinHex files, of NSIS installers, of the listing of Windows help files, of OneNote sections and of where RTF documents and Flash files end" \
      org.opencontainers.image.licenses="GPL-2.0-only"
COPY --from=observer /build/clamav-observer /usr/local/bin/clamav-observer
COPY independent-extract independent-disk-image-files independent-mail-parts independent-mail-content independent-ole2-parts independent-pdf-streams independent-help-file-parts independent-szdd-content independent-onenote-content independent-zip-content-before-damage independent-tnef-content independent-xml-and-xar-parts independent-objects-behind-an-end independent-zip-members-listed-behind-bytes independent-zip-member-record independent-compressed-streams independent-binhex-content independent-symbian-content independent-active-mime-content independent-flash-content independent-install-shield-content independent-zip-data-programs-extract independent-zip-packed-data context-bound-signatures /usr/local/bin/
COPY old_archive_parts.py independent-arj-parts independent-lha-parts independent-egg-parts independent-alz-parts /usr/local/bin/
COPY nsis_installer_reader.py independent-nsis-files independent-nsis-installers independent-nsis-uninstallers /usr/local/bin/
COPY reviewed-bytecode-names /usr/local/share/clamav-observer/
USER clamav
ENTRYPOINT ["/usr/local/bin/clamav-observer"]
