# AI Insider Threat Detection and Prevention

Detects unusual user behaviour in the CERT r4.2 insider threat dataset and responds to it through an identity and access management layer with a live SOC console.

## Highlights

- **Detection:** Isolation Forest, LSTM autoencoder and GraphSAGE GNN models, combined by score fusion
- **Explanations:** SHAP feature impact and graph context for each investigated session
- **Response:** risk-adaptive login with TOTP MFA, RBAC/ABAC and a YAML policy engine, with human confirmation and undo
- **Audit:** SHA-256 hash-chained log
- **Stack:** FastAPI, React, PostgreSQL, Redis, PyTorch, Docker

## How it works

```mermaid
flowchart LR
    A[CERT r4.2 logs] --> B[Detection models]
    B --> C[Risk scorer]
    C --> D[Policy engine]
    D --> E[Enforcement]
    E --> F[SOC console]
    E --> G[Audit log]
```

## Quick start

You need Docker and a copy of the CERT r4.2 dataset.

```bash
cp .env.example .env   # set SECRET_KEY, SERVICE_API_KEY, the seed passwords and CERT_HOST_PATH
docker compose up --build -d
docker compose exec backend python scripts/seed_iam_from_cert.py --cert-root /data/cert
```

- React app: http://localhost:5173
- SOC console: http://localhost:8000/soc

## Scope

This is a prototype. Enforcement uses a mock adapter, so no real directory or EDR is changed, and detection runs in shadow mode. Anomaly rates are not accuracy figures.

---

## IAM + automated prevention layer

Identity & access management and automated response on top of the detection models: risk-adaptive login with
TOTP MFA, RBAC/ABAC authorisation, a YAML risk-to-response policy engine, human-in-the-loop enforcement with
undo, a hash-chained audit log, and a live SOC console at `/soc`. Setup, API, policy and limitations:
[docs/IAM.md](docs/IAM.md). Five-minute review script: [docs/IAM_DEMO_SCRIPT.md](docs/IAM_DEMO_SCRIPT.md).

## License

[MIT](LICENSE)
