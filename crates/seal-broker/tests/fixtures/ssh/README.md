# SSH test keys

Keys made for the SSH tests only, with `ssh-keygen` and `openssl`. None is used anywhere
else.

- `host_*`: the test server's host keys.
- `user_ed25519`, `user_p256`, `user_p384`, `user_rsa` (3072 bits): user keys in
  OpenSSH's format, each with its `.pub`.
- `user_rsa_pkcs1.pem`, `user_rsa_pkcs8.pem`, `user_p256_pkcs8.pem`: the same keys as PEM
  (`ssh-keygen -p -m PEM` and `-m PKCS8`; the P-256 one then through `openssl ec
  -param_enc named_curve | openssl pkcs8 -topk8 -nocrypt`, since `ssh-keygen` wrote the
  curve's parameters out, which `ring` refuses). `user_ed25519_pkcs8.pem` is a separate key,
  from `openssl genpkey -algorithm ed25519`.
- Refused: `user_p521` (P-521, which `ring` cannot sign with), `user_rsa1024` (too
  short), `user_encrypted` (has a passphrase, `secret phrase`) and `user_p256_sec1.pem`
  (SEC 1 PEM).
