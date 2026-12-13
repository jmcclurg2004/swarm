# Override with a reviewed digest to reproduce a validated lab image.
ARG KALI_IMAGE=kalilinux/kali-rolling
FROM ${KALI_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends python3 nmap \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home adapter \
    && mkdir /evidence && chown adapter:adapter /evidence
WORKDIR /opt/adapter
COPY adapter.py ./adapter.py
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python3", "-B", "/opt/adapter/adapter.py"]
