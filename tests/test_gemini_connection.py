
import os
from pathlib import Path
from dotenv import load_dotenv
from google import genai

# Load environment variables
load_dotenv(Path(__file__).resolve().parent.parent / ".env")

api_key = os.getenv("GEMINI_API_KEY")

if not api_key:
    raise ValueError("GEMINI_API_KEY not found in .env")

client = genai.Client(api_key=api_key)

try:
    print("Connecting to Gemini API...\n")

    for model in client.models.list():
        if "generateContent" in (model.supported_actions or []):
            print(model.name)

    print("\nGemini API connection successful!")

except Exception as e:
    print("Gemini connection failed:", e)
