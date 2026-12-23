import torch, torch.nn as nn, torch.nn.functional as F
device = "cuda" if torch.cuda.is_available() else "cpu"
chars = sorted(set(text)); stoi = {c: i for i, c in enumerate(chars)}; itos = {i: c for c, i in stoi.items()}
data = torch.tensor([stoi[c] for c in text], dtype=torch.long)
n = int(0.9 * len(data)); train_data, val_data = data[:n], data[n:]
block, batch = 128, 64
def get_batch(split):
    d = train_data if split == "train" else val_data
    ix = torch.randint(len(d) - block - 1, (batch,))
    x = torch.stack([d[i:i + block] for i in ix]); y = torch.stack([d[i + 1:i + block + 1] for i in ix])
    return x.to(device), y.to(device)

class Head(nn.Module):
    """One head of causal self-attention: each position looks back at earlier positions."""
    def __init__(self, d, hs):
        super().__init__()
        self.q, self.k, self.v = nn.Linear(d, hs, bias=False), nn.Linear(d, hs, bias=False), nn.Linear(d, hs, bias=False)
        self.register_buffer("mask", torch.tril(torch.ones(block, block)))
    def forward(self, x):
        B, T, C = x.shape
        q, k, v = self.q(x), self.k(x), self.v(x)
        att = (q @ k.transpose(-2, -1)) / k.shape[-1] ** 0.5         # how relevant is each earlier token?
        att = att.masked_fill(self.mask[:T, :T] == 0, float("-inf"))  # no peeking at the future
        return F.softmax(att, dim=-1) @ v                             # weighted mix of the values

class Block(nn.Module):
    def __init__(self, d, heads):
        super().__init__()
        self.heads = nn.ModuleList([Head(d, d // heads) for _ in range(heads)]); self.proj = nn.Linear(d, d)
        self.ff = nn.Sequential(nn.Linear(d, 4 * d), nn.GELU(), nn.Linear(4 * d, d))
        self.ln1, self.ln2 = nn.LayerNorm(d), nn.LayerNorm(d)
    def forward(self, x):
        x = x + self.proj(torch.cat([h(self.ln1(x)) for h in self.heads], dim=-1))   # attention: tokens talk
        return x + self.ff(self.ln2(x))                                             # MLP: each token thinks

class TinyGPT(nn.Module):
    def __init__(self, vocab, d=192, heads=6, layers=4):
        super().__init__()
        self.tok, self.pos = nn.Embedding(vocab, d), nn.Embedding(block, d)
        self.blocks = nn.Sequential(*[Block(d, heads) for _ in range(layers)])
        self.ln, self.head = nn.LayerNorm(d), nn.Linear(d, vocab)
    def forward(self, idx, targets=None):
        T = idx.shape[1]
        x = self.tok(idx) + self.pos(torch.arange(T, device=idx.device))
        logits = self.head(self.ln(self.blocks(x)))
        loss = None if targets is None else F.cross_entropy(logits.view(-1, logits.shape[-1]), targets.view(-1))
        return logits, loss
    @torch.no_grad()
    def generate(self, idx, n, temperature=0.8):
        for _ in range(n):
            logits, _ = self(idx[:, -block:])
            probs = F.softmax(logits[:, -1, :] / temperature, dim=-1)
            idx = torch.cat([idx, torch.multinomial(probs, 1)], dim=1)
        return idx

model = TinyGPT(len(chars)).to(device)
print(f"{sum(p.numel() for p in model.parameters())/1e6:.2f}M parameters on {device}")
