import hashlib

md5_digest = hashlib.md5(data).hexdigest()
sha1_digest = hashlib.sha1(data).hexdigest()
sha256_digest = hashlib.sha256(data).hexdigest()
sha384_digest = hashlib.sha384(data).hexdigest()
sha512_digest = hashlib.sha512(data).hexdigest()
