# TRAPWIRE — GitHub TLS & Proxy Certificate Remediation

**Issue Diagnosed:** Git HTTPS operations (`git ls-remote`, `git push`) failed inside the Windows workstation proxy environment (`http_proxy`/`https_proxy=http://127.0.0.1:51257`) with Windows Schannel error `SEC_E_UNTRUSTED_ROOT (0x80090325)`.

---

## 1. Root Cause Analysis

1. System-wide Git configuration (`C:/Program Files/Git/etc/gitconfig`) set `http.sslbackend = schannel`.
2. Windows `schannel` reads only the OS Windows Certificate Store and **ignores** OpenSSL PEM bundle environment variables (`GIT_SSL_CAINFO`).
3. The local runtime environment injects its HTTPS inspection CA certificate exclusively via `GIT_SSL_CAINFO` (`exebox-cert-*.crt` in user `Temp`), causing `schannel` to fail chain verification against `github.com`.

---

## 2. Remediation Implemented (TLS Verification Preserved)

Instead of disabling TLS verification (`http.sslVerify false` or `GIT_SSL_NO_VERIFY`, both strictly prohibited):
- Configured **repository-local** Git TLS backend to OpenSSL:
  ```bash
  git config --local http.sslBackend openssl
  ```
- OpenSSL honors `GIT_SSL_CAINFO` and performs **full X.509 certificate and hostname verification** cleanly.

---

## 3. Verification Evidence

- Confirmed `.git/config` contains `http.sslbackend=openssl` and NO `sslverify=false`.
- Executed live network handshake test outside sandbox (`BypassSandbox: true`):
  ```text
  git ls-remote --heads origin
  -> Exit code: 0
  -> Returned live remote refs (e.g. refs/heads/main) over verified TLS.
  ```
- Note: Setting `git config --global` inside the restricted file sandbox returned permission denied on `C:/Users/akash/.gitconfig`, so repo-local `.git/config` is the cleanest non-invasive configuration for this repository.
