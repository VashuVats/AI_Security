opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=2e-4)
model.train()
for step in range(400):
    ids, labels = train_set[step]
    out = model(input_ids=ids[None].to(model.device), labels=labels[None].to(model.device))
    out.loss.backward()
    opt.step(); opt.zero_grad()
    if step % 50 == 0:
        print(f"step {step:3d}  loss {out.loss.item():.4f}")
model.eval()
print("example output:", extract(test[0][0]))
print("fine-tuned F1:", round(evaluate(), 3))
