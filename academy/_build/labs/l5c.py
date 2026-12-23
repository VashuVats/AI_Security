opt = torch.optim.AdamW(model.parameters(), lr=1e-3)
def sample(prompt="Adversaries may ", n=300):
    idx = torch.tensor([[stoi[c] for c in prompt]], device=device)
    return "".join(itos[i] for i in model.generate(idx, n)[0].tolist())
print("BEFORE training:\n", sample(), "\n")
for step in range(3001):
    xb, yb = get_batch("train")
    _, loss = model(xb, yb)
    opt.zero_grad(); loss.backward(); opt.step()
    if step % 500 == 0:
        with torch.no_grad(): vl = model(*get_batch("val"))[1].item()
        print(f"step {step:4d}  train loss {loss.item():.3f}  val loss {vl:.3f}")
print("\nAFTER training:\n", sample())
