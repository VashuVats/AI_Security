VOCAB = {c: i + 1 for i, c in enumerate(string.ascii_lowercase + string.digits + ".-")}   # 0 = padding
def encode(d, L=32):
    ids = [VOCAB.get(c, 0) for c in d.lower()[:L]]
    return ids + [0] * (L - len(ids))
X = torch.tensor([encode(d) for d in domains])
y = torch.tensor(labels, dtype=torch.float32)
perm = torch.randperm(len(X)); X, y = X[perm], y[perm]
split = int(0.8 * len(X))
print(X.shape, "| train:", split, "| test:", len(X) - split)
