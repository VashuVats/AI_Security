class DGADetector(nn.Module):
    def __init__(self, vocab=len(VOCAB) + 1, emb=32, hidden=64):
        super().__init__()
        self.emb = nn.Embedding(vocab, emb, padding_idx=0)    # each character becomes a learned vector
        self.lstm = nn.LSTM(emb, hidden, batch_first=True)    # reads the domain left to right
        self.out = nn.Linear(hidden, 1)                       # one score: DGA or not
    def forward(self, x):
        h, _ = self.lstm(self.emb(x))
        return self.out(h.max(dim=1).values).squeeze(1)       # max-pool over positions -> logit

model = DGADetector()
print(sum(p.numel() for p in model.parameters()), "parameters")
opt = torch.optim.Adam(model.parameters(), lr=3e-3)
loss_fn = nn.BCEWithLogitsLoss()
for epoch in range(5):
    model.train()
    for i in range(0, split, 128):
        xb, yb = X[i:i + 128], y[i:i + 128]
        opt.zero_grad()
        loss = loss_fn(model(xb), yb)
        loss.backward()
        opt.step()
    model.eval()
    with torch.no_grad():
        acc = ((model(X[split:]) > 0).float() == y[split:]).float().mean().item()
    print(f"epoch {epoch}  train loss {loss.item():.4f}  test accuracy {acc:.3%}")
