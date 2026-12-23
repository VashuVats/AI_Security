cd ai-security-docs/secure-rag-lab
pip install -r requirements.txt httpx
python -m pytest -q
python -m app.evaluate
