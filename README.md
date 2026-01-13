# 3D Web Encryption Portal (v3.0)

A **Cinematic 3D Web Interface** for military-grade hybrid encryption.
Combines a **Next.js + Three.js** frontend with a robust **FastAPI + Python** backend.

## 🚀 Experience
-   **Visuals**: high-end **"Cinematic HUD"** interface with Bloom & Glitch effects.
-   **Interface**: Cyberpunk aesthetic with interactive 3D components (`React Three Fiber`).
-   **Security**: Real AES-256 + RSA-2048 encryption engine.

## 🛠️ Tech Stack
-   **Frontend**: Next.js 14, React Three Fiber, TailwindCSS, Framer Motion.
-   **Backend**: FastAPI, Uvicorn, Python Cryptography.

## 📦 Installation

### 1. Backend Setup
```bash
pip install -r backend/requirements.txt
```

### 2. Frontend Setup
```bash
cd frontend
npm install
```

## 🖥️ Launch Instructions

You need **two** terminal windows.

### Terminal 1: Backend
```bash
# From project root
uvicorn backend.main:app --reload
```

### Terminal 2: Frontend
```bash
cd frontend
npm run dev
```

Open **http://localhost:3000** in your browser.
