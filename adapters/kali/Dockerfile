# Override with a reviewed digest to reproduce a validated lab image.
ARG KALI_IMAGE=kalilinux/kali-rolling
FROM ${KALI_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends python3 nmap netexec smbclient ldap-utils openssl curl ca-certificates \
      bloodhound bloodhound-ce-python certipy-ad responder python3-impacket \
      mimikatz hashcat evil-winrm metasploit-framework \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home adapter \
    && mkdir /evidence && chown adapter:adapter /evidence
WORKDIR /opt/adapter
COPY adapter.py netexec_tool.py network_tools.py advanced_tools.py ./
# NetExec 1.5.1 needs --no-write-check; newer packages can default to ACLs.
RUN mkdir -p /tmp/nxc-check \
    && HOME=/tmp/nxc-check nxc smb --help > /tmp/nxc-help \
    && if grep -q -- --no-write-check /tmp/nxc-help; then \
         echo skip-write > /opt/adapter/share-check-mode; \
       elif grep -q -- --file-write-check /tmp/nxc-help; then \
         echo acl-default > /opt/adapter/share-check-mode; \
       else echo 'Unsupported NetExec share-check interface' >&2; exit 1; fi \
    && rm -rf /tmp/nxc-check /tmp/nxc-help \
    && for tool in nmap nxc smbclient rpcclient ldapsearch openssl curl bloodhound bloodhound-ce-python certipy-ad responder impacket-rpcdump hashcat evil-winrm msfconsole; do command -v "$tool"; done
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python3", "-B", "/opt/adapter/adapter.py"]
