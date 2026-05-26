import os
import httpx
import asyncio
from dotenv import load_dotenv

load_dotenv()

async def list_models():
    api_key = os.getenv("OPENAI_API_KEY")
    url = "https://api.openai.com/v1/models"
    headers = {
        "Authorization": f"Bearer {api_key}"
    }
    async with httpx.AsyncClient() as client:
        try:
            response = await client.get(url, headers=headers, timeout=10)
            if response.status_code == 200:
                models = [m['id'] for m in response.json()['data']]
                print(f"Available models: {models}")
            else:
                print(f"Status: {response.status_code}")
                print(f"Response: {response.text}")
        except Exception as e:
            print(f"Error: {e}")

if __name__ == "__main__":
    asyncio.run(list_models())
