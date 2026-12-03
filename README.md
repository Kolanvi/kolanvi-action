<div align="center">

# 🛡️ KOLANVI SECURITY CORE

**Deterministic DevSecOps & Zero-Egress Security Scanner**

![Status](https://img.shields.io/badge/Status-Active-00E676?style=for-the-badge&logoColor=white)
![Architecture](https://img.shields.io/badge/Architecture-Zero_Egress-9C27B0?style=for-the-badge)
![AI](https://img.shields.io/badge/AI-Zero--AI-29B6F6?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-FFB300?style=for-the-badge)

<br>

> *Fast, deterministic secret and security checks in your workflow — no external LLM APIs and no data egress.*

[Try Live Web Scanner](https://kolanvi.com)

</div>

---

## 💠 The Kolanvi Engine

**Kolanvi** is a deterministic security scanning engine built for engineering teams that need speed and strict data privacy. It runs locally in RAM without sending source code or secrets to external AI models or third-party servers.

## 📐 Architecture Topology

```mermaid
graph TD;
    A[Repository / Codebase] -->|Triggers Scan| B(Kolanvi Local Scanner)
    B -->|0 Bytes Egress / RAM-only| C[AST & Regex Rule Engine]
    C -->|Findings & Exit Code| D[CI/CD or Developer Terminal]
    D -->|Full URL & IaC Audit| E[kolanvi.com]
