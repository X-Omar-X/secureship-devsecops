Hey There, It's Omar here , you wonder what am i doing ? 
# 🔐 SecureShip

### A DevSecOps Security Pipeline for Python Applications

[![Security Pipeline](https://github.com/X-Omar-X/secureship-devsecops/actions/workflows/security-pipeline.yml/badge.svg)](https://github.com/X-Omar-X/secureship-devsecops/actions/workflows/security-pipeline.yml)

SecureShip is a hands-on DevSecOps project that integrates automated security checks into the software development lifecycle.

It demonstrates how security tools can be combined with Docker and GitHub Actions to detect vulnerabilities in application code, dependencies, exposed secrets, and container images before deployment.

## 🎯 Project Objective

Modern development teams rely on multiple security tools, often operating independently.

SecureShip explores how to integrate these tools into an automated CI/CD pipeline, helping developers identify security issues earlier and build more secure applications.

The long-term vision is to evolve SecureShip into a unified security platform that centralizes findings, prioritizes risks, and assists developers with remediation.

## 🛡️ Current Security Pipeline

The project currently integrates four security tools:

| Security Area | Tool | Purpose |
|---|---|---|
| Static Application Security Testing | Bandit | Detects common Python security issues |
| Secret Detection | Gitleaks | Identifies accidentally committed secrets |
| Dependency Security | pip-audit | Checks Python dependencies against known vulnerabilities |
| Container Security | Trivy | Scans Docker images for vulnerabilities |

### CI/CD Workflow

The GitHub Actions pipeline automates the following stages:

1. Checkout the source code.
2. Set up the Python environment.
3. Install project dependencies.
4. Execute application tests.
5. Run Bandit security analysis.
6. Audit Python dependencies with pip-audit.
7. Scan for exposed secrets using Gitleaks.
8. Build the Docker image.
9. Scan the resulting image using Trivy.

The workflow provides automated security validation whenever changes trigger the configured GitHub Actions pipeline.

## 🏗️ Architecture

```mermaid
flowchart TD
    A[Developer] --> B[Git Push]
    B --> C[GitHub Actions]
    C --> D[Install Dependencies]
    D --> E[Application Tests]
    E --> F[Bandit - SAST]
    F --> G[pip-audit - SCA]
    G --> H[Gitleaks - Secret Scanning]
    H --> I[Docker Build]
    I --> J[Trivy - Image Scanning]
    J --> K[Pipeline Result]
```

## ⚙️ Technology Stack

- **Backend:** Python, Flask
- **Containerization:** Docker
- **CI/CD:** GitHub Actions
- **SAST:** Bandit
- **Secret Scanning:** Gitleaks
- **Dependency Auditing:** pip-audit
- **Container Scanning:** Trivy
- **Testing:** pytest

## 🚀 Getting Started

### Prerequisites

- Python 3.10 or newer
- Git
- Docker (optional, for container execution)

### 1. Clone the repository

```bash
git clone https://github.com/X-Omar-X/secureship-devsecops.git
cd secureship-devsecops
```

### 2. Create a virtual environment

**Windows PowerShell:**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```powershell
python -m pip install -r requirements.txt
```

### 4. Run the application

```powershell
python app.py
```

The Flask application is available at:

- Application: http://127.0.0.1:5000/
- Health check: http://127.0.0.1:5000/health

### 5. Run tests

```powershell
python -m pytest -q
```

## 🐳 Docker

Build the application image:

```powershell
docker build -t secureship-api:local .
```

Run the container:

```powershell
docker run -d -p 5000:5000 --name secureship-api secureship-api:local
```

Check the health endpoint:

```powershell
Invoke-RestMethod http://localhost:5000/health
```

Stop the container:

```powershell
docker stop secureship-api
docker rm secureship-api
```

## 🔭 Roadmap

SecureShip is being developed incrementally.

| Version | Planned capabilities |
|---|---|
| v1.0 | Flask application, Docker, automated CI/CD security pipeline |
| v1.1 | Unified scanner engine and normalized security reports |
| v1.2 | Finding deduplication, risk scoring, and prioritization |
| v1.3 | Angular + TypeScript security dashboard |
| v1.4 | AI-assisted vulnerability explanation and remediation |
| v2.0 | Cloud security, Infrastructure as Code scanning, and SBOM integration |

## 🎓 What This Project Demonstrates

- Integrating security into CI/CD pipelines.
- Automating application security testing.
- Python application development with Flask.
- Containerizing applications with Docker.
- Detecting vulnerable dependencies.
- Secret detection and container vulnerability scanning.
- Building a foundation for a modular security platform.

## 📌 Project Status

**Current stage:** DevSecOps pipeline foundation.

SecureShip is an evolving engineering project. Planned capabilities are not yet implemented and will be introduced in future releases.

---

**Built as a learning and portfolio project focused on DevSecOps, Cloud Infrastructure, and Application Security.**
