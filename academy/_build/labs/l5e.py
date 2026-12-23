from sentence_transformers import SentenceTransformer
import numpy as np
embedder = SentenceTransformer("all-MiniLM-L6-v2")          # a small, free embedding model (384 dimensions)
docs = [f"{t['name']}. {t['description'][:500]}" for t in techniques]
E = embedder.encode(docs, normalize_embeddings=True, show_progress_bar=True)
print(E.shape)

def search(query, k=5):
    q = embedder.encode([query], normalize_embeddings=True)[0]
    scores = E @ q                                          # cosine similarity, because vectors are normalised
    for i in np.argsort(-scores)[:k]:
        print(f"{scores[i]:.3f}  {techniques[i]['id']:10s} {techniques[i]['name']}")

search("the attacker dumped lsass memory to steal passwords")
search("they hid the payload by making it look like a legitimate Windows service")
