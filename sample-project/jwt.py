from cryptography import ec

# Classical signature scheme used by a legacy JWT service.
signer = ec.ECDSA(ec.SECP256R1())
# P-256 is also documented here for inventory discovery.
CURVE = "P-256"
