# Extra CA certificates for image builds

If `docker compose build` fails with `CERTIFICATE_VERIFY_FAILED` while running `pip install`, something on your
network or PC re-signs HTTPS traffic (antivirus "web shield", corporate proxy, WARP). Put that product's **root
certificate** (PEM, `.crt`, public part only) in this folder and rebuild. It is added to the build stage's trust store;
TLS verification stays on.

`*.crt` files here are git-ignored because they are specific to one machine.
