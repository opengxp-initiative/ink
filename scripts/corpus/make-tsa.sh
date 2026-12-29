#!/bin/sh
# Creates the synthetic RFC 3161 test PKI in testdata/tsa/ (OpenSSL 3 or later): a P-256 root and a P-256 timestamping
# leaf with a critical timeStamping extended key usage. TEST ONLY: the private keys are committed on purpose so that
# the corpus builder can stamp new anchors reproducibly; nothing outside tests may trust this root.
#   sh scripts/corpus/make-tsa.sh   (run once; tokens are then made by scripts/corpus/tsa.ts and cached)
set -eu
dir=testdata/tsa
mkdir -p "$dir"
cat > "$dir/openssl.cnf" <<'CNF'
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
CN = placeholder
[ ca_ext ]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[ tsa_ext ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[ tsa ]
default_tsa = tsa_config
[ tsa_config ]
serial = ./serial
crypto_device = builtin
signer_digest = sha256
default_policy = 1.3.6.1.4.1.99999.7
digests = sha256
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
CNF
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/root.key"
openssl req -new -x509 -config "$dir/openssl.cnf" -key "$dir/root.key" -subj "/CN=Ink Test TSA Root (TEST ONLY)" \
  -days 3650 -set_serial 1 -extensions ca_ext -out "$dir/root.pem"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/tsa.key"
openssl req -new -config "$dir/openssl.cnf" -key "$dir/tsa.key" -subj "/CN=Ink Test TSA (TEST ONLY)" -out "$dir/tsa.csr"
openssl x509 -req -in "$dir/tsa.csr" -CA "$dir/root.pem" -CAkey "$dir/root.key" -set_serial 2 -days 3000 \
  -extfile "$dir/openssl.cnf" -extensions tsa_ext -out "$dir/tsa.pem"
rm -f "$dir/tsa.csr"
echo "wrote $dir/root.pem and $dir/tsa.pem (test only)"
