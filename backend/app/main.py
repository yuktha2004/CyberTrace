from fastapi import FastAPI

app = FastAPI(
    title="CyberTrace API",
    description="AI-Powered Scam Prevention and Threat Intelligence Platform",
    version="0.1.0",
)


@app.get("/")
def root():
    return {
        "name": "CyberTrace",
        "status": "online",
        "message": "CyberTrace API is running",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "CyberTrace Backend",
    }