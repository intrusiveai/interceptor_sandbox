# The same application on two OpenSSL releases:
#   --target openssl-classical   Python 3.12.16 with OpenSSL 3.0.22, which has no post-quantum algorithms
#   --target openssl-pq          Python 3.13.18 with OpenSSL 3.5.10, which has ML-KEM and ML-DSA
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS openssl-classical
RUN python3 -c "import ssl; assert ssl.OPENSSL_VERSION.startswith('OpenSSL 3.0.'), ssl.OPENSSL_VERSION"
COPY target.py /app/target.py

FROM python:3.13-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS openssl-pq
RUN python3 -c "import ssl; assert ssl.OPENSSL_VERSION.startswith('OpenSSL 3.5.'), ssl.OPENSSL_VERSION"
COPY target.py /app/target.py
