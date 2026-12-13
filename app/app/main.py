
from fastapi import FastAPI
from pydantic import BaseModel, Field
from app.scanner import analyze_text

app = FastAPI(
    title="ScamShield API",
    description="Experimental scam message detection API",
    version="0.1.0"
)


class AnalyzeRequest(BaseModel):
    text: str = Field(
        min_length=1,
        max_length=5000,
        description="Message to analyze. Do not include passwords or OTPs."
    )


@app.get("/")
def home():
    return {
        "project": "ScamShield",
        "version": "0.1.0",
        "status": "running",
        "message": "Welcome to ScamShield API"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy"
    }


@app.post("/analyze")
def analyze(request: AnalyzeRequest):
    return analyze_text(request.text)
  
