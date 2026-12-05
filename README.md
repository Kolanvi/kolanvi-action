<div align="center">

# 🛡️ KOLANVI SECURITY CORE

**Deterministic DevSecOps & Zero-Egress Security Scanner**

![Status](https://img.shields.io/badge/Status-Active-00E676?style=for-the-badge&logoColor=white)
![Architecture](https://img.shields.io/badge/Architecture-Zero_Egress-9C27B0?style=for-the-badge)
![AI](https://img.shields.io/badge/AI-Zero--AI-29B6F6?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-FFB300?style=for-the-badge)

<br>

> *Fast, deterministic secret and security checks in your workflow — no external LLM APIs and no data egress.*

[**Try Live Web & Bundle Scanner on kolanvi.com**](https://kolanvi.com)

</div>

---

## 💠 The Kolanvi Engine

**Kolanvi** is a deterministic security scanning engine built for engineering teams that need speed and strict data privacy. It runs locally in RAM without sending source code or secrets to external AI models or third-party servers.

- **Zero-Egress Privacy:** Source code never leaves your local machine or CI/CD runner.
- **Deterministic Speed:** Compiled rules run in milliseconds with zero LLM hallucinations.
- **Native GitHub Security (`SARIF 2.1.0`):** Surfaces findings directly in Pull Request diffs and the **Security -> Code scanning** tab.
- **Automated `CycloneDX 1.5` SBOM:** Generates a dependency inventory (`sbom.json`) from `requirements.txt` and `package.json`.

---

## 📐 Architecture Topology

```mermaid
graph TD;
    A[Repository / Codebase] -->|Triggers Scan| B(Kolanvi Local Scanner)
    B -->|0 Bytes Egress / RAM-only| C[Rule & Pattern Engine]
    C -->|Findings, SARIF & Exit Code| D[CI/CD or Developer Terminal]
    D -->|Live URL & Bundle Audit| E[kolanvi.com]
