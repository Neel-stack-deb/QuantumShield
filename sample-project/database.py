from Crypto.Cipher import AES

# Example AES-256-GCM database encryption.
key_size = 256
cipher = AES.new(key, AES.MODE_GCM)
mode = "AES-256-GCM"
